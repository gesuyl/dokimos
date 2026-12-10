"""Orchestrate static and VM-backed assessments and write findings and evidence."""

from __future__ import annotations

import dataclasses
import json
import time
from collections.abc import Callable
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from dokimos.agent.render import write_base_report
from dokimos.checks.context import (
    CAP_APP,
    CAP_APP_LIVE,
    CAP_DRIVE,
    CAP_FRIDA,
    CAP_IPA,
    CAP_KEYCHAIN,
    CAP_MITM,
    CAP_RELAY,
    CAP_SOURCE,
    CAP_SSH,
    CAP_STORAGE,
    CheckContext,
)
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.checks.traffic import vm_hosts_by_scheme
from dokimos.config import DokimosConfig, mitm_confdir
from dokimos.evidence.store import EnvironmentManifest, RunDir, RunStore, fresh_manifest
from dokimos.intake.extract import ExtractedBundle
from dokimos.net.guest_proxy import fill_gui_probe
from dokimos.net.store import unique_flows
from dokimos.pipeline.drive import (
    AmbiguousParse,
    DriveAborted,
    InputChannelDead,
    load_drive_steps,
)
from dokimos.pipeline.install import InstallAborted, InstallOutcome
from dokimos.pipeline.snapshots import SnapshotError
from dokimos.progress import progress
from dokimos.report.model import CheckOutcome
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


def _default_drive2() -> Callable[..., Any]:
    from dokimos.pipeline.drive2 import run_drive_2x

    return run_drive_2x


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
        # 2.x keeps machines under machines/; 1.x under VMs/.
        for sub in ("machines", "VMs"):
            candidate = config.vphone_root / sub / vm_name / "vphone.sock"
            if candidate.exists():
                return VphoneSocket(candidate)
        return VphoneSocket(config.vphone_root / "VMs" / vm_name / "vphone.sock")

    return factory


def _default_trust() -> Callable[..., Any]:
    from dokimos.net.guest_proxy import prepare_guest_network

    return prepare_guest_network


def _default_controller_factory(config: DokimosConfig) -> Callable[[], Any]:
    from dokimos.net.control import MitmController

    return lambda: MitmController(f"http://127.0.0.1:{config.proxy.control_port}")


def _discard_vm(config: DokimosConfig, name: str) -> None:
    from dokimos.env.vphone_cli import VphoneCLI

    vphone = VphoneCLI(version_pin=config.vphone_cli_version_pin)
    vphone.vm_stop(name)
    vphone.vm_delete(name)


def _default_checks() -> Any:
    # Reads THIS module's global at call time, so a monkeypatched
    # dokimos.pipeline.run.CHECKS is what runs.
    return CHECKS


@dataclass(frozen=True)
class AppRecovery:
    """Outcome of re-establishing the app process after a drive abort."""

    running: bool
    route: str | None
    detail: str


# Settle after a re-focus / respawn before re-reading frontmost.
_RECOVER_SETTLE = 3.0


def recover_app(
    ssh: Any,
    bundle_id: str,
    *,
    marker: str | None,
    frida_host: Any = None,
) -> AppRecovery:
    """Bring the app to an *attachable* state for the app-dependent checks.

    A drive abort can leave the app backgrounded/wedged while its process is
    still in the table; a frida attach to such a process hangs (it never runs
    the injected agent), so `keychain-protection` ERRORED even though `ps`
    showed the app "running" — and even when frida reported it frontmost.
    Process presence and frontmost are therefore NOT reliable signals here.

    With a frida handle we probe the one property the checks need — can we
    actually attach? — and if not, start a fresh instance (`spawn` + `resume`),
    which yields an attachable process. Without a frida handle, fall back to
    the process-table probe + verified `launch_app`.

    Never raises: a failed recovery is an outcome the caller records and
    degrades on (the keychain check then SKIPS for the missing live-app
    capability instead of ERRORING).
    """
    from dokimos.env.guest import _ps_hit, launch_app

    if frida_host is not None:
        probe = marker or bundle_id

        def attachable() -> bool:
            try:
                session = frida_host.attach(probe)
            except Exception:  # noqa: BLE001 — any attach failure = not attachable
                return False
            with suppress(Exception):  # closing a probe session is hygiene
                session.close()
            return True

        if attachable():
            return AppRecovery(True, "attachable", "app attachable after the abort")
        # The running instance will not accept an attach (suspended/wedged):
        # replace it with a fresh, attachable one.
        try:
            pid = frida_host.spawn([bundle_id])
            frida_host.resume(pid)
        except Exception as exc:  # noqa: BLE001 — recovery degrades, it never aborts
            return AppRecovery(
                False, None, f"app not attachable; respawn failed: {type(exc).__name__}: {exc}"
            )
        time.sleep(_RECOVER_SETTLE)
        if attachable():
            return AppRecovery(True, "respawned", "app respawned and attachable for the checks")
        return AppRecovery(False, None, "app not attachable even after a respawn")

    # No frida handle: the checks that need one are skipped anyway, so a plain
    # process-table probe + verified launch is enough here.
    if marker:
        hit = _ps_hit(ssh, marker)
        if hit:
            return AppRecovery(True, "already-running", f"app still running: {hit.strip()[:160]}")
    try:
        info = launch_app(ssh, bundle_id, frida_host, marker=marker)
    except Exception as exc:  # noqa: BLE001 — recovery degrades, it never aborts
        return AppRecovery(False, None, f"relaunch failed: {type(exc).__name__}: {exc}")
    route = str(info.get("route", "uiopen"))
    return AppRecovery(True, route, f"app relaunched for app-dependent checks ({route})")


def _default_recover_app() -> Callable[..., Any]:
    return recover_app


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
    drive2: Callable[..., Any] | None = None
    frida_factory: Callable[[str], Any] | None = None
    sock_factory: Callable[..., Any] | None = None
    controller_factory: Callable[[], Any] | None = None
    checks: Callable[[], Any] | None = None
    recover_app: Callable[..., Any] | None = None


@dataclass(frozen=True)
class RunOutcome:
    run_dir: Path
    manifest_path: Path
    report_path: Path
    findings_path: Path
    vm_name: str | None
    incomplete_reasons: tuple[str, ...] = ()


def _write_assessment(
    run: RunDir,
    manifest: EnvironmentManifest,
    app_label: str,
    bundle: ExtractedBundle,
    source: Path | None,
    outcomes: list[CheckOutcome],
    *,
    vm_name: str | None = None,
) -> RunOutcome:
    source_scope: dict[str, int | bool | None] = {
        "requested": source is not None,
        "files_scanned": None,
        "oversize_skipped": 0,
        "unreadable_skipped": 0,
        "unreadable_dirs_skipped": 0,
    }
    incomplete = [f"{result.check} errored" for result in outcomes if result.status == "errored"]
    if source is not None:
        source_result = next((result for result in outcomes if result.check == "source-scan"), None)
        counters = (
            "files_scanned",
            "oversize_skipped",
            "unreadable_skipped",
            "unreadable_dirs_skipped",
        )
        if source_result is not None and source_result.status != "errored":
            path = run.evidence / "source-scan" / "hits.json"
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                data = None
            if isinstance(data, dict):
                for key in counters:
                    value = data.get(key)
                    if type(value) is int and value >= 0:
                        source_scope[key] = value
        if source_result is None or source_result.status != "ok":
            incomplete.append("Requested Swift source scan did not complete")
        elif source_scope["files_scanned"] is None:
            incomplete.append("Swift scan inventory unavailable")
        if any(source_scope[key] for key in counters[1:]):
            incomplete.append("Some source files or directories could not be scanned")

    if bundle.skipped_components:
        incomplete.append(f"{len(bundle.skipped_components)} packaged component(s) skipped")
    scope = {
        "binaries": [
            {"path": bundle.archive_binary_path or bundle.binary_path.name, "kind": "main"},
            *(
                {"path": component.archive_path, "kind": component.kind}
                for component in bundle.components
            ),
        ],
        "info_plists": [
            bundle.archive_plist_path or bundle.plist_path.name,
            *(
                str(PurePosixPath(component.archive_path).with_name("Info.plist"))
                for component in bundle.components
                if component.kind == "extension" and component.plist_path is not None
            ),
        ],
        "skipped_artifacts": [
            {"path": path, "reason": reason} for path, reason in bundle.skipped_components
        ],
        "source": source_scope,
        "incomplete_reasons": incomplete,
    }
    report_path = run.root / "report.md"
    findings_path = run.root / "findings.json"
    write_base_report(run.root, render_report_md(outcomes, manifest, app_label, scope=scope))
    findings_path.write_text(render_findings_json(outcomes, manifest, scope=scope))
    run.write_manifest(manifest)
    return RunOutcome(
        run_dir=run.root,
        manifest_path=run.manifest_path,
        report_path=report_path,
        findings_path=findings_path,
        vm_name=vm_name,
        incomplete_reasons=tuple(incomplete),
    )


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
    if static_only and reuse_template:
        raise RunAborted(
            "template reuse requires a VM",
            diagnosis="Use only one of --static-only and --reuse-template.",
        )
    store = RunStore()
    with store.activity():
        if static_only:
            return _static_run(
                ipa_path, config, store, allow_unsigned=allow_unsigned, source=source, deps=deps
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
    store: RunStore,
    *,
    allow_unsigned: bool,
    source: Path | None,
    deps: RunDeps,
) -> RunOutcome:
    inspect = deps.inspect or _default_inspect()
    extract = deps.extract or _default_extract()
    checks = deps.checks or _default_checks
    run = store.create(ipa_path.stem)
    manifest = fresh_manifest()

    def _abort(message: str, diagnosis: str) -> RunAborted:
        run.write_manifest(manifest)
        return RunAborted(message, diagnosis=diagnosis)

    try:
        provenance = inspect(ipa_path)
        manifest.provenance_kind = provenance.kind
        if provenance.cryptid > 0:
            raise _abort(
                f"{ipa_path.name} is appstore — FairPlay-encrypted; decryption deferred",
                diagnosis=(
                    f"cryptid={provenance.cryptid}: the binary in the IPA is ciphertext. "
                    "Static checks cannot inspect a FairPlay-encrypted executable. Use a developer "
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
            bundle_components=bundle.components,
            archive_app_path=bundle.archive_app_path,
        )
        progress("running static checks")
        outcomes = run_checks(checks(), ctx)
        return _write_assessment(run, manifest, ipa_path.stem, bundle, source, outcomes)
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

    def install_vm(name: str | None, *, use_template: bool = False) -> InstallOutcome:
        template_option = {"reuse_template": True} if use_template else {}
        try:
            return install(
                ipa_path, config, vm_name=name, allow_unsigned=allow_unsigned, **template_option
            )
        except InstallAborted as exc:
            raise RunAborted(str(exc), diagnosis=exc.diagnosis) from exc

    progress(f"full assessment: {ipa_path.name}")
    outcome = install_vm(vm_name, use_template=reuse_template)
    progress(f"installed → {outcome.run_dir.name} (vm {outcome.vm_name})")
    try:
        return _run_installed(
            ipa_path, config, outcome, source=source, deps=deps, retry_allowed=vm_name is None
        )
    except InputChannelDead as exc:
        if vm_name is not None:
            raise RunAborted(str(exc), diagnosis=exc.diagnosis) from exc
        run = RunDir(outcome.run_dir)
        try:
            _discard_vm(config, outcome.vm_name)
            replacement = install_vm(None)
            run.artifact("network/drive-input-retry.txt").write_text(
                f"Input failed on {outcome.vm_name}. Retried in {replacement.run_dir.name}.\n"
            )
        except RunAborted:
            raise
        except Exception as exc:
            raise RunAborted(
                "could not replace the assessment VM", diagnosis=_diagnosis_of(exc)
            ) from exc

    return _run_installed(
        ipa_path, config, replacement, source=source, deps=deps, retry_allowed=False
    )


def _run_installed(
    ipa_path: Path,
    config: DokimosConfig,
    outcome: InstallOutcome,
    *,
    source: Path | None,
    deps: RunDeps,
    retry_allowed: bool,
) -> RunOutcome:
    inspect = deps.inspect or _default_inspect()
    extract = deps.extract or _default_extract()
    reconnect = deps.reconnect or _default_reconnect()
    locate = deps.locate or _default_locate()
    snapshot = deps.snapshot or _default_snapshot()
    trust = deps.trust or _default_trust()
    drive = deps.drive or _default_drive()
    drive2 = deps.drive2 or _default_drive2()
    frida_factory = deps.frida_factory or _default_frida_factory(config)
    sock_factory = deps.sock_factory or _default_sock_factory()
    controller_factory = deps.controller_factory or _default_controller_factory(config)
    checks = deps.checks or _default_checks
    recover = deps.recover_app or _default_recover_app()

    run = RunDir(root=outcome.run_dir)
    manifest: EnvironmentManifest | None = None
    try:
        manifest = _manifest_of(outcome.manifest_path)
        provenance = outcome.provenance or inspect(ipa_path)
        manifest.bundle_id = provenance.bundle_id  # attach's run-dir card reads it
        if source is not None:
            from dokimos.sast.source import record_source_commit

            manifest.source_commit = record_source_commit(source)
        ssh = reconnect(config, outcome.vm_name, run.logs)
        from dokimos.env.transport import active_transport

        manifest.transport = active_transport().mode
        if manifest.transport == "relay":
            run.artifact("network/transport.txt").write_text(
                "guest transport: relayed over an Apple ssh loopback tunnel\n"
                "reason: direct blocked by macOS Local Network Privacy (EHOSTUNREACH)\n"
            )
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

            capabilities = {CAP_IPA, CAP_SSH, CAP_STORAGE, CAP_MITM}
            if active_transport().relayed:
                capabilities.add(CAP_RELAY)
            drive_flows: list[dict] | None = None
            drive_completed = False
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
                    capabilities.add(CAP_KEYCHAIN)
            # Prevent display sleep from suspending the app during the drive.
            from dokimos.env.screen import KeepAwake

            def _degrade_drive(exc: DriveAborted) -> None:
                # Preserve partial evidence when the drive aborts.
                nonlocal drive_flows
                # The app process was verified running before the abort: grant
                # CAP_APP so app-dependent checks run on the pre-abort state
                # (each carries the drive-abort caveat) instead of skipping.
                if getattr(exc, "app_verified", False):
                    capabilities.add(CAP_APP)
                d = exc.diagnosis
                # The message names the step (e.g. the missing label); the
                # diagnosis explains it. Keep both — the selector is lost if
                # only the diagnosis is recorded.
                detail = f"{exc} — {d}" if d else str(exc)
                manifest.drive_status = (
                    f"aborted: {detail[:280]}…" if len(detail) > 280 else f"aborted: {detail}"
                )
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

            progress("driving the app")
            # The drive updates this plain flag (no frida/ssh from the keep-awake
            # thread) so KeepAwake can recover a mid-drive lock instead of only
            # swiping blindly.
            app_state = {"foreground": True}
            # Guest-state push stream: the drive reports the source it used back
            # through sense_state (readable even on an abort); each accepted
            # event is appended to the run's event timeline.
            sense_state: dict[str, str] = {}
            events_path = run.artifact("sensing/events.jsonl")

            def _guest_event_sink(event: Any) -> None:
                try:
                    with events_path.open("a") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "kind": event.kind,
                                    "t_guest": event.t_guest,
                                    "t_host": event.t_host,
                                    "data": event.data,
                                }
                            )
                            + "\n"
                        )
                except OSError:
                    pass  # evidence must never break the drive

            with (
                KeepAwake(sock, app_foreground=lambda: app_state["foreground"])
                if sock is not None
                else nullcontext()
            ):
                try:
                    if config.control == "2x":
                        result = drive2(
                            outcome.vm_name,
                            controller,
                            provenance.bundle_id,
                            load_drive_steps(config),
                            run,
                            config=config,
                            event_sink=_guest_event_sink,
                        )
                    else:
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
                            app_state=app_state,
                            guest_state_mode=config.guest_state,
                            sense_state=sense_state,
                            event_sink=_guest_event_sink,
                        )
                    drive_flows = result.flows
                    capabilities.add(CAP_APP)
                    capabilities.add(CAP_APP_LIVE)
                    capabilities.add(CAP_DRIVE)
                    drive_completed = True
                except InputChannelDead as exc:
                    _degrade_drive(exc)
                    if retry_allowed:
                        raise
                except (AmbiguousParse, DriveAborted) as exc:
                    _degrade_drive(exc)

                # Record which guest-state source backed this drive (observability,
                # mirroring manifest.transport). Readable even after an abort.
                if sense_state.get("guest_state"):
                    manifest.guest_state = sense_state["guest_state"]

                # The capture window has no client or process identity.
                if trust_outcome is not None and drive_completed:
                    observed = vm_hosts_by_scheme(unique_flows(drive_flows or []), "https")
                    observation = (
                        "HTTPS observed during VM drive; app attribution unavailable"
                        if observed
                        else "no HTTPS observed during VM drive"
                    )
                    run.artifact("network/trust.json").write_text(
                        json.dumps(
                            _as_dict(fill_gui_probe(trust_outcome, observation)),
                            indent=2,
                            default=str,
                        )
                    )

                # Persist the app's buffered preferences before the container is
                # read: the drive's UserDefaults writes (e.g. plaintext
                # credentials) can still sit in cfprefsd's memory, and a snapshot
                # taken now would read a stale plist and miss them. Best-effort —
                # a failed flush degrades the snapshot, never the run.
                from dokimos.pipeline.snapshots import flush_preferences

                flush_preferences(ssh)

                # Post-abort state is still evidence: snapshot regardless.
                after = _snapshot_or_none(
                    snapshot, ssh, container, run.artifact("storage/after.json")
                )

                # The abort's diagnostic can background (and get the app reaped).
                # Re-establish a live process AFTER the after-snapshot so the
                # storage before/after diff still describes the drive window, not
                # the recovery. Only a confirmed-live app earns CAP_APP_LIVE, so
                # keychain SKIPS (not ERRORs) when the app cannot be recovered.
                # Only worth attempting when the app was seen running this run.
                if not drive_completed and CAP_APP in capabilities:
                    recovery = recover(
                        ssh,
                        provenance.bundle_id,
                        marker=bundle.binary_path.name,
                        frida_host=frida_host,
                    )
                    run.artifact("checks/app-recovery.txt").write_text(recovery.detail + "\n")
                    if recovery.running:
                        capabilities.add(CAP_APP_LIVE)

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
                    bundle_components=bundle.components,
                    archive_app_path=bundle.archive_app_path,
                    drive_completed=drive_completed,
                )
                progress("running checks")
                outcomes = run_checks(checks(), ctx)
        finally:
            # Close the forwarded Frida listener with the guest connection.
            if frida_host is not None and hasattr(frida_host, "close"):
                frida_host.close()
            ssh.close()

        progress("writing report")
        return _write_assessment(
            run, manifest, ipa_path.stem, bundle, source, outcomes, vm_name=outcome.vm_name
        )
    except InputChannelDead as exc:
        if manifest is not None:
            run.write_manifest(manifest)
        if retry_allowed:
            raise
        raise RunAborted(str(exc), diagnosis=exc.diagnosis) from exc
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
