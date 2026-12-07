"""Install an IPA in a VM and verify traffic through the assessment proxy."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from dokimos.config import DokimosConfig, mitm_confdir
from dokimos.env.lifecycle import app_template_path, app_template_ready
from dokimos.env.socket import SocketError, VphoneSocket
from dokimos.env.ssh import ReconnectingSsh
from dokimos.evidence.store import RunDir, RunStore, fresh_manifest
from dokimos.intake.install import registered_app_path
from dokimos.intake.provenance import Provenance
from dokimos.net.control import MitmController
from dokimos.net.guest_proxy import CANARY_HOST, prepare_guest_network
from dokimos.pipeline.steps import reconnect_ssh
from dokimos.progress import progress


class InstallAborted(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass
class InstallDeps:
    vphone: Any
    clone: Callable[..., tuple[str, str]]
    resolve_guest: Callable[..., str]
    ssh_wait: Callable[..., Any]
    nat_addr: Callable[[str], str]
    inspect: Callable[..., Any]
    install: Callable[..., dict]
    ensure_mitm: Callable[..., Any]
    controller: Callable[[], MitmController]


@dataclass(frozen=True)
class InstallOutcome:
    run_dir: Path
    manifest_path: Path
    vm_name: str
    guest_ip: str
    traffic_verified: bool
    provenance: Provenance | None = None


def prepare_app_template(
    ipa_path: Path,
    config: DokimosConfig,
    *,
    allow_unsigned: bool = False,
    deps: InstallDeps | None = None,
) -> str:
    """Install from a private copy and publish the stopped VM under its IPA hash."""
    with TemporaryDirectory(prefix="dokimos-template-") as directory:
        staged = Path(directory) / ipa_path.name
        try:
            shutil.copyfile(ipa_path, staged)
            template = app_template_path(config, staged)
        except OSError as exc:
            raise InstallAborted("could not stage the IPA", diagnosis=_diagnosis_of(exc)) from exc

        if app_template_ready(template):
            return template.name
        if template.exists() or template.is_symlink():
            raise InstallAborted(
                "app template is unavailable",
                diagnosis=f"Stop or remove the incomplete template VM {template.name}.",
            )

        deps = deps or _real_deps(config)
        outcome = run_install(staged, config, allow_unsigned=allow_unsigned, deps=deps)
        deps.vphone.vm_stop(outcome.vm_name)
        if not app_template_ready(template.with_name(outcome.vm_name)):
            raise InstallAborted(
                "could not publish app template",
                diagnosis=f"The installed VM {outcome.vm_name} is incomplete or still running.",
            )
        deps.vphone.vm_rename(outcome.vm_name, template.name)
    return template.name


def run_install(
    ipa_path: Path,
    config: DokimosConfig,
    *,
    vm_name: str | None = None,
    deps: InstallDeps | None = None,
    allow_unsigned: bool = False,
    reuse_template: bool = False,
) -> InstallOutcome:
    deps = deps or _real_deps(config)
    store = RunStore()
    with store.activity():
        return _run_install(
            ipa_path,
            config,
            store,
            vm_name=vm_name,
            deps=deps,
            allow_unsigned=allow_unsigned,
            reuse_template=reuse_template,
        )


def _run_install(
    ipa_path: Path,
    config: DokimosConfig,
    store: RunStore,
    *,
    vm_name: str | None,
    deps: InstallDeps,
    allow_unsigned: bool,
    reuse_template: bool,
) -> InstallOutcome:
    reused_vm = vm_name is not None
    run = store.create(ipa_path.stem)
    manifest = fresh_manifest()

    def _abort(message: str, diagnosis: str) -> InstallAborted:
        run.write_manifest(manifest)
        return InstallAborted(message, diagnosis=diagnosis)

    try:
        if reused_vm and reuse_template:
            raise _abort(
                "cannot select two VM sources",
                diagnosis="Use only one of --vm and --reuse-template.",
            )
        manifest.vphone_cli_version = deps.vphone.version()
        manifest.vphone_cli_pin = config.vphone_cli_version_pin

        provenance = deps.inspect(ipa_path)
        manifest.provenance_kind = provenance.kind
        if not provenance.supported:
            if allow_unsigned and provenance.kind == "unsigned":
                manifest.unsigned_allowed = True
            else:
                raise _abort(
                    f"{ipa_path.name} is {provenance.kind} — unsupported for installation",
                    diagnosis=provenance.notes,
                )

        template = None
        if vm_name is None:
            clone_config = config
            if reuse_template:
                candidate = app_template_path(config, ipa_path)
                if app_template_ready(candidate):
                    template = candidate
                    clone_config = replace(config, golden_name=candidate.name)
            try:
                vm_name, guest_ip = deps.clone(deps.vphone, clone_config, ipa_path.stem, run.logs)
            except Exception as exc:
                raise _abort("clone failed", diagnosis=_diagnosis_of(exc)) from exc
        else:
            # A reused VM's DHCP lease moves between boots — locate the
            # RUNNING guest's current address by name, never assume it.
            guest_ip = deps.resolve_guest(vm_name, run.logs)
        manifest.vm_name = vm_name
        manifest.guest_ip = guest_ip
        progress(f"vm ready: {vm_name} at {guest_ip}")

        info = deps.vphone.vm_info(vm_name)
        manifest.ios_version, manifest.ios_build = info.ios_version, info.ios_build
        manifest.variant, manifest.vm_udid = info.variant, info.udid

        # Adopt a healthy proxy with the expected addon to avoid port conflicts between runs.
        mitm_log = run.logs / "mitmdump.log"
        mitm, mitm_mode = deps.ensure_mitm(
            mitm_log,
            config.proxy.listen_port,
            config.proxy.control_port,
            mitm_confdir(config),
        )
        controller = deps.controller()
        manifest.mitm_mode = mitm_mode
        manifest.mitm_pid = getattr(mitm, "pid", None)
        if mitm_mode != "adopted":
            try:
                _wait_controller(controller, timeout=20)
            except InstallAborted as exc:
                raise _abort(str(exc), diagnosis=exc.diagnosis) from exc
        manifest.mitmproxy_version = _mitm_version()

        try:
            # Installation and proxy configuration require root.
            ssh = deps.ssh_wait(guest_ip, replace(config.ssh, user="root"))
        except Exception as exc:
            raise _abort("ssh wait failed", diagnosis=_diagnosis_of(exc)) from exc

        # Late boot is violent: sshd restarts AND the interface bounces with a
        # fresh DHCP lease, so the original address can go stale mid-install.
        # Reconnect by RE-RESOLVING the guest (locator scan), never by re-dialing
        # the address that just died — see pipeline/steps.py.
        ssh = ReconnectingSsh(ssh, reconnect=lambda: reconnect_ssh(config, vm_name or "", run.logs))

        from dokimos.env.transport import active_transport

        manifest.transport = active_transport().mode
        _record_transport(run, manifest.transport)

        # One finally region covers everything that holds the ssh connection so
        # close happens on every path — success and every abort below.
        try:
            try:
                nat_ip = deps.nat_addr(guest_ip)
            except Exception as exc:
                raise _abort("NAT address discovery failed", diagnosis=_diagnosis_of(exc)) from exc
            if template is not None and registered_app_path(ssh, provenance.bundle_id):
                manifest.install_route = "template"
            else:
                try:
                    result = deps.install(
                        config.install_route,
                        ssh,
                        ipa_path,
                        provenance.bundle_id,
                        nat_ip,
                        sock=_vm_socket(vm_name, config),
                        reused_vm=reused_vm,
                    )
                except Exception as exc:
                    raise _abort("install route failed", diagnosis=_diagnosis_of(exc)) from exc
                manifest.install_route = result.get("route")
                if not result.get("ok"):
                    raise _abort("install failed", diagnosis=str(result.get("detail")))
            progress(f"installed via {manifest.install_route}")

            # ONE shared env-layer prep callable (pipeline and MCP install
            # path consume the same one): proxy plist -> CA trust -> canary
            # -> profile-state read. Degrades internally; the canary-abort
            # contract is preserved HERE, by checking the outcome's leg.
            try:
                network = prepare_guest_network(
                    ssh,
                    controller,
                    proxy_host=nat_ip,
                    proxy_port=config.proxy.listen_port,
                    confdir=mitm_confdir(config),
                )
            except Exception as exc:
                # prepare degrades by contract — a raise here is a transport
                # death (ssh gone), an environment failure like any other.
                raise _abort("guest network prep failed", diagnosis=_diagnosis_of(exc)) from exc
            # BOTH paths write the SAME network/trust.json shape (the run's
            # trust seam re-writes it after reconnecting).
            run.artifact("network/trust.json").write_text(
                json.dumps(asdict(network), indent=2, default=str)
            )
            if network.errors and "proxy" in network.errors:
                # The explicit proxy canary can pass even when system proxy setup fails.
                raise _abort(
                    "guest proxy config failed",
                    diagnosis=network.errors["proxy"],
                )
            manifest.traffic_verified = network.canary
            if not network.canary:
                diagnosis = (
                    f"Guest curl to http://{CANARY_HOST}/ did not surface in mitmproxy. "
                    "Proxy plist injection or configd reload failed — check "
                    f"{mitm_log} and the VM screen. If the host firewall blocked the "
                    "guest, allow python/mitmdump incoming on the NAT interface."
                )
                if network.errors and "canary" in network.errors:
                    diagnosis += f" Canary leg error: {network.errors['canary']}"
                raise _abort(
                    "traffic canary never appeared in the addon",
                    diagnosis=diagnosis,
                )
        finally:
            ssh.close()

        # Capture evidence after network verification, without blocking on encoder readiness.
        _screenshot_evidence(vm_name, config, run)
        run.write_manifest(manifest)
        run.write_meta(
            {
                "vm_name": vm_name,
                "guest_ip": guest_ip,
                "install_route": manifest.install_route,
                "mitm_pid": getattr(mitm, "pid", None),
            }
        )
        return InstallOutcome(run.root, run.manifest_path, vm_name, guest_ip, True, provenance)
    except InstallAborted:
        raise
    except Exception as exc:
        # catch-all: EVERY environment failure aborts after the manifest write
        raise _abort(f"run failed: {exc}", diagnosis=_diagnosis_of(exc)) from exc


def _record_transport(run: RunDir, mode: str | None) -> None:
    """Record how the guest was reached — never silent when it was relayed."""
    if mode == "relay":
        run.artifact("network/transport.txt").write_text(
            "guest transport: relayed over an Apple ssh loopback tunnel\n"
            "reason: direct blocked by macOS Local Network Privacy (EHOSTUNREACH)\n"
        )


def _diagnosis_of(exc: Exception) -> str:
    """Abort diagnoses must carry the cause's own diagnosis, not just its message —
    dokimos env errors (VphoneError/SshError/GuestError/...) raise with a `diagnosis`
    attribute that says what to do about it."""
    detail = getattr(exc, "diagnosis", None)
    return f"{exc} — {detail}" if detail else str(exc)


def _wait_controller(controller: MitmController, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            controller.health()
            return
        except Exception:
            time.sleep(0.5)
    raise InstallAborted(
        "mitmproxy control API never came up", diagnosis="see logs/mitmdump.log in the run dir"
    )


def _vm_socket(
    vm_name: str, config: DokimosConfig, *, timeout: float | None = None
) -> VphoneSocket | None:
    if config.vphone_root is None:
        return None
    path = config.vphone_root / "VMs" / vm_name / "vphone.sock"
    if timeout is None:
        return VphoneSocket(path)
    return VphoneSocket(path, timeout=timeout)


def _screenshot_evidence(vm_name: str, config: DokimosConfig, run: RunDir) -> None:
    try:
        sock = _vm_socket(vm_name, config, timeout=2.0)
        if sock is None:
            raise SocketError(
                "screenshot socket unavailable", diagnosis="VM root is not configured"
            )
        sock.screenshot(path=str(run.artifact("screenshots/after-install.png")))
    except Exception as exc:  # noqa: BLE001 — recorded as evidence
        diagnosis = getattr(exc, "diagnosis", "")
        run.artifact("screenshots/after-install.ERROR.txt").write_text(
            f"screenshot unavailable: {type(exc).__name__}: {exc}\ndiagnosis: {diagnosis}\n"
        )


def _mitm_version() -> str | None:
    """Deterministic: query mitmdump --version, never parse the log (the log's
    first line can be a port-rebind error banner on back-to-back runs)."""
    result = subprocess.run(
        ["mitmdump", "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    if result.returncode == 0:
        return result.stdout.strip().splitlines()[0][:120]
    return None


def _real_deps(config: DokimosConfig) -> InstallDeps:
    from dokimos.env.guest import GuestLocator, host_nat_addr
    from dokimos.env.lifecycle import clone_for_assessment
    from dokimos.env.ssh import wait_ssh_ready
    from dokimos.env.vphone_cli import VphoneCLI
    from dokimos.host.runner import LocalCommandRunner
    from dokimos.intake.install import install_ipa
    from dokimos.intake.provenance import inspect_ipa
    from dokimos.net.process import ensure_mitm

    runner = LocalCommandRunner()
    vphone = VphoneCLI(version_pin=config.vphone_cli_version_pin)
    vm_root = config.vphone_root or Path.home() / ".vphone"
    return InstallDeps(
        vphone=vphone,
        resolve_guest=lambda vm_name, run_logs: GuestLocator(None, vm_root / "VMs").resolve(
            vm_name, run_logs / "vm-launch.log", timeout=180
        ),
        # Seam-boundary adapters: the pipeline calls clone positionally and
        # nat_addr/install with one arg each; the real callables differ
        # (run_logs is keyword-only, host_nat_addr needs a runner, install_ipa
        # returns an InstallResult dataclass the pipeline consumes as a dict).
        clone=lambda vp, cfg, label, run_logs: clone_for_assessment(
            vp, cfg, label, run_logs=run_logs
        ),
        ssh_wait=wait_ssh_ready,
        nat_addr=lambda ip: host_nat_addr(ip, runner),
        inspect=inspect_ipa,
        install=lambda route, ssh, ipa, bundle, nat, sock=None, *, reused_vm=False: asdict(
            install_ipa(route, ssh, ipa, bundle, nat, sock=sock, reused_vm=reused_vm)
        ),
        ensure_mitm=ensure_mitm,
        controller=lambda: MitmController(f"http://127.0.0.1:{config.proxy.control_port}"),
    )
