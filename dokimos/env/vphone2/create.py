"""The fixed `vm create` stage sequence, driven directly through `vphone-cli`."""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from dokimos.env.vphone2 import host_policy

# The stage list is canonical in `dokimos.host.live.CREATE_STAGES` (the live view
# ticks it off from the `# stage …` markers `_stage` feeds); this pipeline does
# not keep a second copy.

_CPU, _MEMORY, _DISK, _NETWORK = 8, 8192, 64, "nat"


@dataclass(frozen=True)
class CreateResult:
    ok: bool
    template_id: str | None = None
    failed_stage: str | None = None
    detail: str = ""
    seconds: float = 0.0


class CreateRunner:
    def __init__(
        self,
        cli: Any,
        *,
        bundle: Path,
        library_root: Path,
        live: Any = None,
        arm: Callable[..., str] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._cli = cli
        self._bundle = bundle
        self._library_root = library_root
        self._live = live
        self._sleep = sleep
        self._current: str = "find template"
        self._arm = arm or (lambda *a, **k: host_policy.arm_amfi(bundle, cli))
        # Stream the tool's real output into the live tail (the `# stage …`
        # markers only advance the list and are hidden there).
        if self._live is not None and hasattr(self._cli, "set_line_sink"):
            self._cli.set_line_sink(self._feed)

    def _feed(self, line: str) -> None:
        if self._live is not None:
            self._live.feed(line)

    def _stage(self, label: str) -> None:
        self._feed(f"# stage {label}")

    def _boot_detached(self, start: Callable[[], Any], *, log_path: Path) -> Any:
        """Arm, start a detached guest boot, and re-arm + retry once if it dies
        immediately with an AMFI refusal (AMFI refuses at exec, so a blocked
        launch is gone within a moment)."""
        from dokimos.env.vphone2.host_policy import is_amfi_blocked

        for _ in range(2):
            self._arm()
            proc = start()
            for _ in range(20):
                if proc.poll() is not None:
                    break
                self._sleep(0.3)
            if proc.poll() is None:
                return proc
            text = self._read_log(log_path)
            if not is_amfi_blocked(text):
                raise RuntimeError(text.strip()[-300:] or "the guest boot exited early")
        raise RuntimeError(
            "AMFI blocked vphone-vm twice; run `dokimos vm setup` to re-arm the allowlist."
        )

    @staticmethod
    def _read_log(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def _ecid(self, build: str) -> str:
        """The ECID the DFU boot wrote to ``udid-prediction.txt`` (``ECID=…``,
        else the UDID's second half)."""
        path = self._library_root / build / "udid-prediction.txt"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return ""
        udid = ""
        for line in text.splitlines():
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key == "ECID" and value:
                return value
            if key == "UDID":
                udid = value
        return udid.split("-", 1)[1] if "-" in udid else ""

    def run(
        self,
        name: str,
        *,
        iphone_source: str,
        cloudos_source: str,
        device: str | None = None,
        preset: str = "standard",
    ) -> CreateResult:
        began = time.monotonic()
        self._current = "find template"
        build = "template-" + uuid4().hex[:8]
        try:
            self._stage("find template")
            found = self._cli.template_find(
                iphone_source=iphone_source,
                cloudos_source=cloudos_source,
                preset=preset,
                disk=_DISK,
                device=device,
            )
            if found.get("usable") and found.get("id"):
                return self._clone(name, found["id"], began)
            self._build(build, iphone_source, cloudos_source, device, preset)
            self._current = "adopt template"
            self._stage("adopt template")
            adopted = self._cli.template_adopt(
                build, iphone_source=iphone_source, cloudos_source=cloudos_source
            )
            return self._clone(name, adopted["id"], began)
        except Exception as exc:  # noqa: BLE001 — reported as a diagnosis
            return CreateResult(False, None, self._current, str(exc), time.monotonic() - began)

    def _build(
        self,
        build: str,
        iphone_source: str,
        cloudos_source: str,
        device: str | None,
        preset: str,
    ) -> None:
        self._current = "create machine"
        self._stage("create machine")
        self._cli.vm_new(build, cpu=_CPU, memory=_MEMORY, disk=_DISK)
        self._current = "prepare firmware"
        self._stage("prepare firmware")
        self._cli.fw_prepare(
            build, iphone_source=iphone_source, cloudos_source=cloudos_source, device=device
        )
        self._current = "patch firmware"
        self._stage("patch firmware")
        # `fw kernelcache` stages *and* links in one user pass, and vphone
        # refuses to build it as root, so there is no follow-up sudo `--link-only`.
        self._cli.fw_kernelcache(build)
        self._cli.fw_patch(build, preset=preset)
        self._current = "restore"
        self._stage("restore")
        dfu_log = self._library_root / build / "dokimos-dfu.log"
        dfu = self._boot_detached(
            lambda: self._cli.vm_launch_dfu(build, log_path=dfu_log), log_path=dfu_log
        )
        # The DFU boot is detached (its own session), so it outlives this process
        # unless stopped. Stop it on every way out — a failed restore, a timeout,
        # or Ctrl-C (`BaseException`) — or a `vphone-vm --dfu` lingers on a
        # machine that a later stage, or a `vm delete`, takes away underneath it.
        try:
            # The DFU boot writes the device identity once it is up; that file is
            # the gate the restore waits on (`recovery-probe` uses its ECID).
            identity = self._library_root / build / "udid-prediction.txt"
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if identity.exists():
                    break
                if dfu.poll() is not None:  # the boot died rather than reaching DFU
                    raise RuntimeError(
                        self._read_log(dfu_log).strip()[-300:] or "the DFU boot exited early"
                    )
                self._sleep(1)
            else:
                raise RuntimeError("the machine did not enter DFU mode within 30 seconds")
            ecid = self._ecid(build)
            for _ in range(90):
                if self._cli.recovery_probe(ecid).returncode == 0:
                    break
                self._sleep(2)
            else:
                raise RuntimeError("the device did not answer in DFU mode")
            self._cli.restore(build)
        except BaseException:
            with contextlib.suppress(Exception):  # best-effort stop of a failing run
                self._cli.vm_stop(build)
                dfu.wait(timeout=20)
            raise
        self._cli.vm_stop(build)
        with contextlib.suppress(Exception):  # `vm stop` ends the DFU boot
            dfu.wait(timeout=20)
        self._current = "install CFW"
        self._stage("install CFW")
        self._cli.cfw_install(build)
        self._current = "trim template"
        self._stage("trim template")
        # The trim tier is always `standard`: `--preset` selects the template
        # build via `vm template find`; vphone-cli's trim `--tier` is a separate
        # axis and only `standard` is wired here.
        self._cli.template_trim(build)
        self._current = "setup template"
        self._stage("setup template")
        self._cli.template_setup(build)

    def _clone(self, name: str, template_id: str, began: float) -> CreateResult:
        self._current = "clone machine"
        self._stage("clone machine")
        self._cli.vm_create_from_template(
            name, template=template_id, cpu=_CPU, memory=_MEMORY, network=_NETWORK
        )
        self._current = "first boot"
        self._stage("first boot")
        launch_log = self._library_root / name / "dokimos-launch.log"
        self._boot_detached(
            lambda: self._cli.vm_launch_detached(name, log_path=launch_log), log_path=launch_log
        )
        return CreateResult(True, template_id, None, "", time.monotonic() - began)
