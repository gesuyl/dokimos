"""The fixed `vm create` stage sequence, driven directly through `vphone-cli`."""

from __future__ import annotations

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

    def _feed(self, line: str) -> None:
        if self._live is not None:
            self._live.feed(line)

    def _stage(self, label: str) -> None:
        self._feed(f"# stage {label}")

    def _boot(self, launch: Callable[[], Any]) -> Any:
        """Arm, run one guest boot, and re-arm + retry once if AMFI refuses."""
        from dokimos.env.vphone2.host_policy import is_amfi_blocked

        def blocked(exc: Exception) -> bool:
            # The command output sits in diagnosis (and, for _checked, in the message too).
            return is_amfi_blocked(str(exc)) or is_amfi_blocked(getattr(exc, "diagnosis", ""))

        self._arm()
        try:
            return launch()
        except Exception as exc:  # noqa: BLE001
            if not blocked(exc):
                raise
            self._arm()
            try:
                return launch()
            except Exception as again:  # noqa: BLE001
                if not blocked(again):
                    raise
                raise RuntimeError(
                    "AMFI blocked vphone-vm twice; run `dokimos vm setup` to re-arm the "
                    f"allowlist. ({getattr(again, 'diagnosis', '') or again})"
                ) from again

    def _ecid(self, build: str) -> str:
        path = self._library_root / build / "udid-prediction.txt"
        try:
            return path.read_text(encoding="utf-8").split("\n", 1)[0].strip()
        except OSError:
            return ""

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
            self._build(build, iphone_source, cloudos_source, device)
            self._current = "adopt template"
            self._stage("adopt template")
            adopted = self._cli.template_adopt(
                build, iphone_source=iphone_source, cloudos_source=cloudos_source
            )
            return self._clone(name, adopted["id"], began)
        except Exception as exc:  # noqa: BLE001 — reported as a diagnosis
            return CreateResult(False, None, self._current, str(exc), time.monotonic() - began)

    def _build(
        self, build: str, iphone_source: str, cloudos_source: str, device: str | None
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
        staged = self._cli.fw_kernelcache(build)
        if "[+] Staged." in staged.stdout:
            self._cli.fw_kernelcache_link(build)
        self._cli.fw_patch(build)
        self._current = "restore"
        self._stage("restore")
        self._boot(lambda: self._cli.vm_launch_dfu(build))
        for _ in range(90):
            if self._cli.recovery_probe(self._ecid(build)).returncode == 0:
                break
            self._sleep(2)
        else:
            raise RuntimeError("the device did not answer in DFU mode")
        self._cli.restore(build)
        self._cli.vm_stop(build)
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
        self._arm()
        self._cli.vm_launch_detached(
            name, log_path=self._library_root / name / "dokimos-launch.log"
        )
        return CreateResult(True, template_id, None, "", time.monotonic() - began)
