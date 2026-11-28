"""Print VM connection details and optionally open a root SSH session."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig
from dokimos.env.vphone_cli import VphoneError


class AttachAborted(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class ConnectionCard:
    vm_name: str
    guest_ip: str
    ssh_cmd: str
    frida_forward_cmd: str
    frida_addr: str
    proxy: str
    control_api: str
    flow_count: int | None
    bundle_id: str | None
    container_path: str | None


def format_card(card: ConnectionCard) -> str:
    flows = str(card.flow_count) if card.flow_count is not None else "unreachable"
    return (
        f"== dokimos attach — {card.vm_name} ({card.guest_ip}) ==\n"
        f"SSH (root):     {card.ssh_cmd}\n"
        f"frida forward:  {card.frida_forward_cmd}\n"
        f"                then: frida -H {card.frida_addr}   "
        "(frida-server binds guest loopback)\n"
        f"mitm proxy:     {card.proxy}   control: {card.control_api}   flows: {flows}\n"
        f"app:            bundle {card.bundle_id or 'unknown'}; "
        f"container {card.container_path or 'not located'}"
    )


def _exec_ssh(ip: str) -> None:
    """Process replacement — never returns in real use; tests swap this seam."""
    os.execvp("ssh", ["ssh", f"root@{ip}", "-p", "22222"])


@dataclass
class AttachDeps:
    """Injectable seams. Fields left as `None` resolve to the real callables
    lazily at use time (RunDeps precedent) — the locator default is built per
    call because its serial-log hint depends on the resolved run dir."""

    vm_list: Callable[[], list[str]] | None = None
    locator: Callable[[str], str] | None = None
    socket_check: Callable[[str], None] | None = None
    controller: Callable[[], Any] | None = None
    ssh_connect: Callable[[str], Any] | None = None
    locate_container: Callable[[Any, str], str | None] | None = None
    exec_ssh: Callable[[str], None] | None = None


def _default_vm_list(config: DokimosConfig) -> Callable[[], list[str]]:
    from dokimos.env.vphone_cli import VphoneCLI

    vphone = VphoneCLI(version_pin=config.vphone_cli_version_pin)
    return lambda: [vm.name for vm in vphone.vm_list()]


def _default_locator(config: DokimosConfig, run_dir: Path | None) -> Callable[[str], str]:
    from dokimos.env.guest import GuestLocator

    root = config.vphone_root or Path.home() / ".vphone"
    run_log = run_dir / "logs" / "vm-launch.log" if run_dir is not None else None

    def locate(vm_name: str) -> str:
        # Clone outside a run dir parks logs under ./runs/_env/ (env clone
        # precedent); GuestLocator tolerates the log being absent anyway.
        log = run_log if run_log is not None else Path("runs/_env") / f"attach-{vm_name}.log"
        return GuestLocator(None, root / "VMs").resolve(vm_name, log, timeout=180)

    return locate


def _default_socket_check(config: DokimosConfig) -> Callable[[str], None]:
    from dokimos.env.socket import VphoneSocket

    root = config.vphone_root or Path.home() / ".vphone"

    def check(vm_name: str) -> None:
        # No path: the screenshot rides the JSON line and writes nothing —
        # this is a liveness probe, not evidence capture.
        VphoneSocket(root / "VMs" / vm_name / "vphone.sock").screenshot()

    return check


def _default_controller(config: DokimosConfig) -> Callable[[], Any]:
    from dokimos.net.control import MitmController

    return lambda: MitmController(f"http://127.0.0.1:{config.proxy.control_port}")


def _default_ssh_connect(config: DokimosConfig) -> Callable[[str], Any]:
    from dataclasses import replace

    from dokimos.env.ssh import wait_ssh_ready

    root_cfg = replace(config.ssh, user="root")  # reconnect_ssh precedent
    return lambda ip: wait_ssh_ready(ip, root_cfg)


def _default_locate_container() -> Callable[[Any, str], str | None]:
    from dokimos.pipeline.snapshots import locate_data_container

    return locate_data_container


def _diagnosis_of(exc: Exception) -> str:
    """Env errors carry a `diagnosis` that says what to do — keep it, never
    just the message (same policy as pipeline/run.py)."""
    detail = getattr(exc, "diagnosis", None)
    return f"{exc} — {detail}" if detail else str(exc)


def _resolve_target(
    target: str, vm_list: Callable[[], list[str]]
) -> tuple[str, str | None, Path | None]:
    """(vm_name, bundle_id, run_dir). A dir holding manifest.json is a run-dir
    target (vm/bundle from the manifest); anything else must name a live
    dokimos VM. Every failure aborts with a diagnosis — never a guess."""
    path = Path(target)
    if path.is_dir() and (path / "manifest.json").is_file():
        try:
            manifest = json.loads((path / "manifest.json").read_text())
        except (OSError, ValueError) as exc:
            raise AttachAborted(
                f"run manifest unreadable: {path}",
                diagnosis=f"{type(exc).__name__}: {exc} — inspect manifest.json before retrying.",
            ) from exc
        vm_name = manifest.get("vm_name")
        if not vm_name:
            raise AttachAborted(
                "static-only run has no VM to attach to",
                diagnosis=(
                    f"{path}: manifest.json carries no vm_name — a static-only run "
                    "keeps no VM alive. Attach a VM name instead (`dokimos env list`)."
                ),
            )
        bundle = manifest.get("bundle_id")
        return str(vm_name), (str(bundle) if bundle else None), path
    vms = vm_list()
    if target not in vms:
        existing = ", ".join(vms) if vms else "(none)"
        raise AttachAborted(
            f"{target} is not a dokimos VM",
            diagnosis=(
                f"existing dokimos VMs: {existing} — `dokimos env list` / "
                "`dokimos env clone <label>`."
            ),
        )
    return target, None, None


def _card_of(
    vm_name: str,
    ip: str,
    config: DokimosConfig,
    *,
    flow_count: int | None,
    bundle_id: str | None,
    container_path: str | None,
) -> ConnectionCard:
    port = config.ssh.port
    return ConnectionCard(
        vm_name=vm_name,
        guest_ip=ip,
        ssh_cmd=f"ssh root@{ip} -p {port}   (password: {config.ssh.password})",
        frida_forward_cmd=f"ssh -L 27042:127.0.0.1:27042 root@{ip} -p {port}",
        frida_addr="127.0.0.1:27042",
        proxy=f"http://127.0.0.1:{config.proxy.listen_port}",
        control_api=f"http://127.0.0.1:{config.proxy.control_port}/health",
        flow_count=flow_count,
        bundle_id=bundle_id,
        container_path=container_path,
    )


def attach(
    target: str, config: DokimosConfig, *, shell: bool = True, deps: AttachDeps | None = None
) -> int:
    deps = deps or AttachDeps()
    # The vm-list env seam (eager VphoneCLI construction + the vm_list() call)
    # is as much "the environment" as the locator/socket seams: a broken
    # vphone floor aborts with its diagnosis, never a traceback.
    try:
        vm_list = deps.vm_list or _default_vm_list(config)
        vm_name, bundle_id, run_dir = _resolve_target(target, vm_list)
    except AttachAborted:
        raise
    except (VphoneError, OSError) as exc:
        raise AttachAborted(
            f"could not list dokimos VMs for {target!r}", diagnosis=_diagnosis_of(exc)
        ) from exc

    locator = deps.locator or _default_locator(config, run_dir)
    try:
        ip = locator(vm_name)
    except Exception as exc:  # noqa: BLE001 — GuestLocator failure: abort with its diagnosis
        raise AttachAborted(
            f"could not locate guest {vm_name}", diagnosis=_diagnosis_of(exc)
        ) from exc

    socket_check = deps.socket_check or _default_socket_check(config)
    try:
        socket_check(vm_name)
    except Exception as exc:  # noqa: BLE001 — no answer on vphone.sock: never fabricate a card
        raise AttachAborted(
            f"{vm_name} is not answering on vphone.sock", diagnosis=_diagnosis_of(exc)
        ) from exc

    controller = deps.controller or _default_controller(config)
    try:
        flow_count: int | None = len(controller().flows(limit=1000))
    except Exception:  # noqa: BLE001 — control API down degrades the card, never aborts
        flow_count = None

    ssh_connect = deps.ssh_connect or _default_ssh_connect(config)
    try:
        ssh = ssh_connect(ip)
    except Exception as exc:  # noqa: BLE001 — SshError carries the diagnosis
        raise AttachAborted(f"SSH to root@{ip} failed", diagnosis=_diagnosis_of(exc)) from exc

    container_path: str | None = None
    if bundle_id:
        locate_container = deps.locate_container or _default_locate_container()
        try:
            container_path = locate_container(ssh, bundle_id)
        except Exception:  # noqa: BLE001 — lookup degrades to "not located"
            container_path = None

    card = _card_of(
        vm_name,
        ip,
        config,
        flow_count=flow_count,
        bundle_id=bundle_id,
        container_path=container_path,
    )
    print(format_card(card))
    if shell:
        (deps.exec_ssh or _exec_ssh)(ip)
        return 0  # reached only by test fakes — the real exec_ssh replaces the process
    close = getattr(ssh, "close", None)
    if callable(close):
        close()
    return 0
