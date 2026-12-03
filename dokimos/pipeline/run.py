"""Orchestrate static and VM-backed assessments and write findings and evidence."""

from __future__ import annotations

import contextlib
import dataclasses
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.checks.context import (
    CAP_APP,
    CAP_FRIDA,
    CAP_IPA,
    CAP_MITM,
    CAP_SOURCE,
    CAP_SSH,
    CheckContext,
)
from dokimos.checks.pinning import app_hosts_by_scheme
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.config import DokimosConfig, mitm_confdir
from dokimos.evidence.store import EnvironmentManifest, RunDir, RunStore, fresh_manifest
from dokimos.net.guest_proxy import fill_gui_probe
from dokimos.pipeline.drive import (
    AmbiguousParse,
    DriveAborted,
    InputChannelDead,
    load_drive_steps,
)
from dokimos.pipeline.install import InstallAborted
from dokimos.pipeline.snapshots import SnapshotError
from dokimos.report.render import render_findings_json, render_report_md


class RunAborted(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def _default_install() -> Callable[..., Any]:
    from dokimos.pipeline.install import run_install

    return run_install


def _default_inspect() -> Callable[..., Any]:
    from dokimos.intake.provenance import inspect_ipa

    return inspect_ipa


def _default_extract() -> Callable[..., Any]:
    from dokimos.intake.extract import extract_bundle

    return extract_bundle


def _default_reconnect() -> Callable[..., Any]:
    from dokimos.pipeline.steps import reconnect_ssh

    return reconnect_ssh


def _default_locate() -> Callable[..., Any]:
    from dokimos.pipeline.snapshots import locate_data_container

    return locate_data_container


def _default_snapshot() -> Callable[..., Any]:
    from dokimos.pipeline.snapshots import snapshot_container

    return snapshot_container


def _default_drive() -> Callable[..., Any]:
    from dokimos.pipeline.drive import run_drive

    return run_drive


def _default_frida_factory(config: DokimosConfig) -> Callable[[str], Any]:
    from dataclasses import replace

    from dokimos.env.frida import ForwardedFrida

    # Transport: the golden VM's
    # frida-server binds the guest loopback only, so the host reaches it
    # through an SSH direct-tcpip forward as root.
    ssh_cfg = replace(config.ssh, user="root")
    return lambda guest_ip: ForwardedFrida(guest_ip, ssh_cfg)


def _default_sock_factory() -> Callable[..., Any]:
    from dokimos.env.socket import VphoneSocket

    def factory(vm_name: str, config: DokimosConfig) -> Any:
        if config.vphone_root is None:
            return None
        return VphoneSocket(config.vphone_root / "VMs" / vm_name / "vphone.sock")

    return factory


def _default_trust() -> Callable[..., Any]:
    from dokimos.net.guest_proxy import prepare_guest_network

    return prepare_guest_network


def _default_controller_factory(config: DokimosConfig) -> Callable[[], Any]:
    from dokimos.net.control import MitmController

    return lambda: MitmController(f"http://127.0.0.1:{config.proxy.control_port}")


def _default_retry_env(config: DokimosConfig, app_label: str) -> Callable[[str], tuple[str, str]]:
    """The real fresh-clone retry: stop+delete the wedged VM, clone anew."""

    def _retry(old_name: str) -> tuple[str, str]:
        from dokimos.env.lifecycle import clone_for_assessment
        from dokimos.env.vphone_cli import VphoneCLI

        vphone = VphoneCLI(version_pin=config.vphone_cli_version_pin)
        vphone.vm_stop(old_name)
        vphone.vm_delete(old_name)
        log_dir = (
            config.vphone_root / "logs" if config.vphone_root else Path.home() / ".vphone" / "logs"
        )
        log_dir.mkdir(parents=True, exist_ok=True)
        new_name, new_ip = clone_for_assessment(vphone, config, app_label, run_logs=log_dir)
        return new_name, new_ip

    return _retry


def _default_checks() -> Any:
    # Reads THIS module's global at call time, so a monkeypatched
    # dokimos.pipeline.run.CHECKS is what runs.
    return CHECKS


@dataclass
class RunDeps:
    """Injectable seams. Fields left as `None` resolve to the real callables
    lazily at use time — binding them at class definition time would freeze
    the default and defeat monkeypatched fakes. The full-path seams
    (reconnect onward) are never touched by static-only runs."""

    install: Callable[..., Any] | None = None
    inspect: Callable[..., Any] | None = None
    extract: Callable[..., Any] | None = None
    reconnect: Callable[..., Any] | None = None
    locate: Callable[..., Any] | None = None
    snapshot: Callable[..., Any] | None = None
    trust: Callable[..., Any] | None = None
    drive: Callable[..., Any] | None = None
    frida_factory: Callable[[str], Any] | None = None
    sock_factory: Callable[..., Any] | None = None
    controller_factory: Callable[[], Any] | None = None
    checks: Callable[[], Any] | None = None
    # InputChannelDead retry seam: takes the wedged VM's name, returns a
    # FRESH clone's (name, ip). None (default) resolves to the real
    # stop+delete+reclone at call time.
    retry_env: Callable[[str], tuple[str, str]] | None = None


@dataclass(frozen=True)
class RunOutcome:
    run_dir: Path
    manifest_path: Path
    report_path: Path
    findings_path: Path
    vm_name: str | None


def run_assessment(
    ipa_path: Path,
    config: DokimosConfig,
    *,
    static_only: bool = False,
    allow_unsigned: bool = False,
    vm_name: str | None = None,
    source: Path | None = None,
    deps: RunDeps | None = None,
    reuse_template: bool = False,
) -> RunOutcome:
    if source is not None:
        source = source.resolve()
        if not source.is_dir():
            raise RunAborted(
                f"--source {source} is not a directory",
                diagnosis=(
                    "the source checkout path must be an existing directory; the "
                    "manifest records its git HEAD beside the IPA provenance"
                ),
            )
    deps = deps or RunDeps()
    if static_only:
        if reuse_template:
            raise RunAborted(
                "template reuse requires a VM",
                diagnosis="Use only one of --static-only and --reuse-template.",
            )
        return _static_run(
            ipa_path, config, allow_unsigned=allow_unsigned, source=source, deps=deps
        )
    return _full_run(
        ipa_path,
        config,
        allow_unsigned=allow_unsigned,
        vm_name=vm_name,
        source=source,
        deps=deps,
        reuse_template=reuse_template,
    )


def _static_run(
    ipa_path: Path,
    config: DokimosConfig,
    *,
    allow_unsigned: bool,
    source: Path | None,
    deps: RunDeps,
) -> RunOutcome:
    inspect = deps.inspect or _default_inspect()
    extract = deps.extract or _default_extract()
    checks = deps.checks or _default_checks
    store = RunStore()
    run = store.create(ipa_path.stem)
    manifest = fresh_manifest()

    def _abort(message: str, diagnosis: str) -> RunAborted:
        run.write_manifest(manifest)
        return RunAborted(message, diagnosis=diagnosis)

    try:
        provenance = inspect(ipa_path)
        manifest.provenance_kind = provenance.kind
        if provenance.kind == "appstore":
            raise _abort(
                f"{ipa_path.name} is appstore — FairPlay-encrypted; decryption deferred",
                diagnosis=(
                    "cryptid=1: the binary in the IPA is ciphertext and static checks "
                    "cannot inspect a FairPlay-encrypted executable. Use a developer "
                    "or TestFlight build."
                ),
            )
        if allow_unsigned and provenance.kind == "unsigned":
            manifest.unsigned_allowed = True

        bundle = extract(ipa_path, run.evidence / "app")
        manifest.bundle_id = bundle.bundle_id
        if source is not None:
            from dokimos.sast.source import record_source_commit

            manifest.source_commit = record_source_commit(source)
        ctx = CheckContext(
            run=run,
            ipa_path=ipa_path,
            binary_path=bundle.binary_path,
            plist_path=bundle.plist_path,
            bundle_id=bundle.bundle_id,
            provenance=provenance,
            capabilities=frozenset({CAP_IPA} | ({CAP_SOURCE} if source is not None else set())),
            source_root=source,
            sast_exclude=config.sast_exclude,
        )
        outcomes = run_checks(checks(), ctx)
        report_path = run.root / "report.md"
        findings_path = run.root / "findings.json"
        report_path.write_text(render_report_md(outcomes, manifest, ipa_path.stem))
        findings_path.write_text(render_findings_json(outcomes, manifest))
        run.write_manifest(manifest)
        return RunOutcome(
            run_dir=run.root,
            manifest_path=run.manifest_path,
            report_path=report_path,
            findings_path=findings_path,
            vm_name=None,
        )
    except RunAborted:
        raise
    except Exception as exc:  # noqa: BLE001 — policy: abort after partial manifest
        raise _abort(f"run failed: {exc}", diagnosis=_diagnosis_of(exc)) from exc


def _full_run(
    ipa_path: Path,
    config: DokimosConfig,
    *,
    allow_unsigned: bool,
    vm_name: str | None,
    source: Path | None,
    deps: RunDeps,
    reuse_template: bool,
) -> RunOutcome:
    install = deps.install or _default_install()
    inspect = deps.inspect or _default_inspect()
    extract = deps.extract or _default_extract()
    reconnect = deps.reconnect or _default_reconnect()
    locate = deps.locate or _default_locate()
    snapshot = deps.snapshot or _default_snapshot()
    trust = deps.trust or _default_trust()
    drive = deps.drive or _default_drive()
    frida_factory = deps.frida_factory or _default_frida_factory(config)
    sock_factory = deps.sock_factory or _default_sock_factory()
    controller_factory = deps.controller_factory or _default_controller_factory(config)
    checks = deps.checks or _default_checks

    try:
        template_option = {"reuse_template": True} if reuse_template else {}
        outcome = install(
            ipa_path, config, vm_name=vm_name, allow_unsigned=allow_unsigned, **template_option
        )
    except InstallAborted as exc:
        # The frozen spine owns its aborts (and its partial manifest): translate
        # so `dokimos run` speaks one exception language, keeping the diagnosis.
        raise RunAborted(str(exc), diagnosis=exc.diagnosis) from exc

    run = RunDir(root=outcome.run_dir)
    manifest: EnvironmentManifest | None = None
    try:
        manifest = _manifest_of(outcome.manifest_path)
        provenance = inspect(ipa_path)
        manifest.bundle_id = provenance.bundle_id  # attach's run-dir card reads it
        if source is not None:
            from dokimos.sast.source import record_source_commit

            manifest.source_commit = record_source_commit(source)
        ssh = reconnect(config, outcome.vm_name, run.logs)
        frida_host: Any = None
        try:
            container = locate(ssh, provenance.bundle_id)
            before = _snapshot_or_none(
                snapshot, ssh, container, run.artifact("storage/before.json")
            )

            # Recheck proxy and trust after reconnecting and save the outcome.
            controller = controller_factory()
            proxy_probe: dict[str, Any] = {}
            if config.frida:
                frida_host = frida_factory(outcome.guest_ip)
                if deps.trust is None:
                    from dokimos.net.guest_proxy import read_system_proxy

                    proxy_probe["read_active_proxy"] = lambda: read_system_proxy(frida_host)
            trust_outcome: Any = None  # None = the seam failed; nothing to fill
            try:
                trust_outcome = trust(
                    ssh,
                    controller,
                    confdir=mitm_confdir(config),
                    proxy_host=_nat_toward_guest(config, outcome.guest_ip),
                    proxy_port=config.proxy.listen_port,
                    **proxy_probe,
                )
                run.artifact("network/trust.json").write_text(
                    json.dumps(_as_dict(trust_outcome), indent=2, default=str)
                )
            except Exception as exc:  # noqa: BLE001 — recorded as evidence
                run.artifact("network/trust.ERROR.txt").write_text(
                    f"prepare_guest_network failed: {type(exc).__name__}: {exc}\n"
                    f"  diagnosis: {getattr(exc, 'diagnosis', '')}\n"
                )

            capabilities = {CAP_IPA, CAP_SSH, CAP_MITM}
            drive_flows: list[dict] | None = None
            drive_completed = False  # aborted drives: gui_probe stays None (not run)
            sock = sock_factory(outcome.vm_name, config)
            # Use the executable name as the process-table marker for launch verification.
            bundle = extract(ipa_path, run.evidence / "app")
            # Share one forwarded Frida connection across the driver and checks.
            if frida_host is not None:
                # A dead frida-server degrades the capability; the keychain
                # check then reports SKIPPED naming it — visible, never fatal.
                if not frida_host.healthy():
                    if hasattr(frida_host, "close"):
                        frida_host.close()
                    frida_host = None
                else:
                    capabilities.add(CAP_FRIDA)
            # Prevent display sleep from suspending the app during the drive.
            from contextlib import nullcontext

            from dokimos.env.screen import KeepAwake

            retry_env = deps.retry_env or _default_retry_env(config, ipa_path.stem)
            current_vm = outcome.vm_name

            def _degrade_drive(exc: DriveAborted) -> None:
                # Preserve partial evidence when the drive aborts.
                nonlocal drive_flows
                d = exc.diagnosis
                manifest.drive_status = f"aborted: {d[:200]}…" if len(d) > 200 else f"aborted: {d}"
                partial = exc.flows
                if partial:
                    drive_flows = partial
                    try:
                        run.artifact("network/drive-abort-flows.json").write_text(
                            json.dumps(partial, indent=2)
                        )
                    except OSError as write_exc:
                        # The degrade path must never convert to an abort:
                        # record the loss beside the path that is not.
                        run.artifact("network/drive-abort-flows.ERROR.txt").write_text(
                            f"stash write failed: {write_exc}\n  flows lost: {len(partial)}\n"
                        )

            with KeepAwake(sock) if sock is not None else nullcontext():
                for drive_attempt in (1, 2) if retry_env is not None else (1,):
                    try:
                        result = drive(
                            ssh,
                            sock,
                            controller,
                            provenance.bundle_id,
                            load_drive_steps(config),
                            run,
                            ipa_path=ipa_path,
                            process_marker=bundle.binary_path.name,
                            frida=frida_host,
                            sudo_password=config.ssh.password,
                        )
                        drive_flows = result.flows
                        capabilities.add(CAP_APP)
                        drive_completed = True
                        break
                    except InputChannelDead as exc:
                        # Per-boot input wedge: tear down, clone fresh, rebuild the
                        # handles, drive once more. The final attempt falls
                        # through to the generic degrade below.
                        if drive_attempt == 1 and retry_env is not None:
                            run.artifact("network/drive-input-retry.txt").write_text(
                                f"input channel wedged on {current_vm} (attempt 1) — "
                                "re-cloning and retrying the drive once\n"
                            )
                            with contextlib.suppress(Exception):
                                ssh.close()
                            current_vm, new_ip = retry_env(current_vm)
                            ssh = reconnect(config, current_vm, run.logs)
                            sock = sock_factory(current_vm, config)
                            if config.frida:
                                frida_host = frida_factory(new_ip)
                                if not frida_host.healthy():
                                    frida_host = None
                                else:
                                    capabilities.add(CAP_FRIDA)
                            continue
                        _degrade_drive(exc)
                        break
                    except (AmbiguousParse, DriveAborted) as exc:
                        _degrade_drive(exc)
                        break

                # Use the app’s drive traffic to verify whether GUI TLS reached the proxy.
                if trust_outcome is not None and drive_completed:
                    verdict = (
                        "pass"
                        if app_hosts_by_scheme(drive_flows or [], "https")
                        else "fail: no decrypted app https in the drive window"
                    )
                    run.artifact("network/trust.json").write_text(
                        json.dumps(
                            _as_dict(fill_gui_probe(trust_outcome, verdict)),
                            indent=2,
                            default=str,
                        )
                    )

                # Post-abort state is still evidence: snapshot regardless.
                after = _snapshot_or_none(
                    snapshot, ssh, container, run.artifact("storage/after.json")
                )

                if source is not None:
                    capabilities.add(CAP_SOURCE)

                ctx = CheckContext(
                    run=run,
                    ipa_path=ipa_path,
                    binary_path=bundle.binary_path,
                    plist_path=bundle.plist_path,
                    bundle_id=bundle.bundle_id,
                    provenance=provenance,
                    ssh=ssh,
                    frida=frida_host,
                    mitm=controller,
                    sock=sock,
                    container_path=container,
                    snapshots={"before": before, "after": after},
                    drive_flows=drive_flows,
                    capabilities=frozenset(capabilities),
                    source_root=source,
                    sast_exclude=config.sast_exclude,
                )
                outcomes = run_checks(checks(), ctx)
        finally:
            # Close the forwarded Frida listener with the guest connection.
            if frida_host is not None and hasattr(frida_host, "close"):
                frida_host.close()
            ssh.close()

        report_path = run.root / "report.md"
        findings_path = run.root / "findings.json"
        report_path.write_text(render_report_md(outcomes, manifest, ipa_path.stem))
        findings_path.write_text(render_findings_json(outcomes, manifest))
        run.write_manifest(manifest)
        return RunOutcome(
            run_dir=run.root,
            manifest_path=run.manifest_path,
            report_path=report_path,
            findings_path=findings_path,
            vm_name=current_vm,
        )
    except RunAborted:
        if manifest is not None:
            run.write_manifest(manifest)
        raise
    except Exception as exc:  # noqa: BLE001 — policy: abort after partial manifest
        if manifest is not None:
            run.write_manifest(manifest)
        raise RunAborted(f"run failed: {exc}", diagnosis=_diagnosis_of(exc)) from exc


def _manifest_of(path: Path) -> EnvironmentManifest:
    """Load the spine's manifest: it is the environment record only install
    can write (VM identity, mitm lifecycle, traffic verdict) and the report's
    Environment section renders it."""
    try:
        return EnvironmentManifest.from_json(path.read_text())
    except (OSError, ValueError, TypeError) as exc:
        raise RunAborted(
            f"install manifest unreadable: {path}",
            diagnosis=(
                f"{type(exc).__name__}: {exc}. run_install writes it on every path, so "
                "the run dir is damaged — inspect it before retrying."
            ),
        ) from exc


def _nat_toward_guest(config: DokimosConfig, guest_ip: str) -> str:
    """Host address on the NAT interface — recompute per run, never cache."""
    from dokimos.env.guest import host_nat_addr
    from dokimos.host.runner import LocalCommandRunner

    return host_nat_addr(guest_ip, LocalCommandRunner())


def _as_dict(obj: Any) -> dict:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    return {"result": str(obj)}


def _snapshot_or_none(
    snapshot: Callable[..., Any], ssh: Any, container: str | None, out: Path
) -> Path | None:
    """None is a TOLERATED outcome (bundle not installed / SnapshotError): the
    storage check raises on a missing snapshot — recorded as ERRORED, never
    read as "the app wrote nothing" — and the reason is preserved beside the
    path that is not, so a degraded snapshot is never a silent one."""
    if container is None:
        return None
    try:
        return snapshot(ssh, container, out)
    except SnapshotError as exc:
        out.with_name(out.name + ".ERROR.txt").write_text(
            f"snapshot failed: {exc}\n  diagnosis: {exc.diagnosis}\n"
        )
        return None


def _diagnosis_of(exc: Exception) -> str:
    """Abort diagnoses carry the cause's own diagnosis, not just its message —
    dokimos env errors raise with a `diagnosis` that says what to do about it."""
    detail = getattr(exc, "diagnosis", None)
    return f"{exc} — {detail}" if detail else str(exc)
