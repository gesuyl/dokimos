"""Assess an IPA on the vphone 2.x substrate (``control=2x``).

Same product shape as ``pipeline.run`` (install -> drive -> checks -> report) and
the same check registry, but the guest is reached entirely through the vphoned
API: the storage snapshot, keychain and network come from ``env.vphone2``, the
drive from ``pipeline.drive2``. No SSH; Frida is used only for the opt-in
``frida_deep`` mode.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import threading
import time
from pathlib import Path
from typing import Any

from dokimos.checks.context import (
    CAP_APP,
    CAP_APP_LIVE,
    CAP_GUEST,
    CAP_IPA,
    CAP_KEYCHAIN,
    CAP_MITM,
    CAP_SOURCE,
    CAP_STORAGE,
    CheckContext,
)
from dokimos.checks.runner import run_checks
from dokimos.config import DokimosConfig, mitm_confdir
from dokimos.env.vphone2 import (
    VphonedRPC,
    VphoneSession,
    flush_preferences,
    install_ipa,
    locate_data_container,
    prepare_guest_network,
    snapshot_container,
    socket_path,
)
from dokimos.env.vphone2.bundle import bundle_path, library_root
from dokimos.env.vphone2.create import CreateRunner
from dokimos.env.vphone2.host_policy import arm_amfi
from dokimos.env.vphone2.session import wait_for_guest
from dokimos.env.vphone2.vphone import VphoneCLI
from dokimos.evidence.store import RunStore, fresh_manifest
from dokimos.net.control import MitmController
from dokimos.net.process import ensure_mitm
from dokimos.pipeline import run as run_mod
from dokimos.pipeline.drive2 import run_drive_2x
from dokimos.pipeline.drive_contract import DriveAborted, load_drive_steps
from dokimos.progress import progress


def run_assessment_2x(
    ipa_path: Path,
    config: DokimosConfig,
    store: RunStore,
    *,
    allow_unsigned: bool,
    source: Path | None,
    deps: Any,
    vm_name: str | None = None,
) -> Any:
    inspect = deps.inspect or run_mod._default_inspect()
    extract = deps.extract or run_mod._default_extract()
    checks = deps.checks or run_mod._default_checks
    run = store.create(ipa_path.stem)
    manifest = fresh_manifest()

    def _abort(message: str, diagnosis: str) -> Exception:
        run.write_manifest(manifest)
        return run_mod.RunAborted(message, diagnosis=diagnosis)

    machine = vm_name or config.golden_name
    try:
        core_bundle = bundle_path(config.bundle_version) if config.bundle_version else None
        if core_bundle is None or not core_bundle.exists():
            raise _abort(
                "the vphone Core Bundle is not installed",
                diagnosis="run `dokimos vm setup` to download it",
            )
        provenance = inspect(ipa_path)
        manifest.vphone_cli_version = "vphone 2.x"
        manifest.vphone_cli_pin = config.bundle_version
        manifest.provenance_kind = provenance.kind
        if not provenance.supported and not (allow_unsigned and provenance.kind == "unsigned"):
            raise _abort(
                f"{ipa_path.name} is {provenance.kind}",
                diagnosis=provenance.notes,
            )
        if allow_unsigned and provenance.kind == "unsigned":
            manifest.unsigned_allowed = True

        bundle = extract(ipa_path, run.evidence / "app")
        manifest.bundle_id = bundle.bundle_id
        if source is not None:
            from dokimos.sast.source import record_source_commit

            manifest.source_commit = record_source_commit(source)

        lib_root = config.library_root or library_root(config.vphone_root)
        cli = VphoneCLI(
            core_bundle, library_root=lib_root, download_connections=config.ipsw_connections
        )
        machine_info = cli.machine(machine)
        if machine_info is None and config.iphone_source and config.cloudos_source:
            progress(f"creating 2.x machine {machine} from its template")
            created = CreateRunner(cli, bundle=core_bundle, library_root=lib_root).run(
                machine,
                iphone_source=config.iphone_source,
                cloudos_source=config.cloudos_source,
                device=config.device,
            )
            if not created.ok:
                # The create caught its own stage failure and returned it; a
                # bare "not found" here would hide why (and it reads as if the
                # machine were never made rather than that the build failed).
                stage = created.failed_stage or "an early stage"
                reason = f": {created.detail}" if created.detail else ""
                raise _abort(
                    f"creating 2.x machine {machine!r} failed at {stage}{reason}",
                    diagnosis=f"run `dokimos vm create {machine}` to see the live stage output",
                )
            machine_info = cli.machine(machine)
        if machine_info is None:
            raise _abort(
                f"vphone 2.x machine {machine!r} not found",
                diagnosis=(
                    "create the machine with `dokimos vm create`, or set "
                    "iphone_source/cloudos_source in dokimos.toml to build it from a template"
                ),
            )
        manifest.vm_name = machine
        session = _session(config, machine)
        if not machine_info.running:
            progress(f"booting 2.x machine {machine}")
            # A reboot dropped the in-memory AMFI admission; re-arm before this
            # lifecycle boot too, or `vphone-vm` hits "AMFI blocked vphone-vm".
            arm_amfi(core_bundle, cli)
            cli.vm_launch_detached(machine, log_path=lib_root / machine / "dokimos-launch.log")
            if not wait_for_guest(_rpc(config, machine), timeout=300.0):
                raise _abort(
                    f"vphone 2.x machine {machine!r} did not come up",
                    diagnosis="vphoned did not answer on vphone.sock within 300s",
                )
        # The drive unlocks before its steps (drive2.run_drive_2x); doing it here
        # too was a redundant `screen.unlock` (which is exclusive).
        _record_device(manifest, session, config)

        progress("installing the app (host re-sign + apps.install)")
        installed = install_ipa(cli, machine, session, ipa_path, bundle.bundle_id)
        manifest.install_route = "apps.install"
        container = locate_data_container(session, bundle.bundle_id) or installed.data_container
        manifest.guest_ip = _guest_ipv4(session)

        before = (
            snapshot_container(session, container, run.artifact("storage/before.json"))
            if container
            else None
        )

        proxy_host = _host_toward(manifest.guest_ip)
        mitm, mode = ensure_mitm(
            run.logs / "mitmdump.log",
            config.proxy.listen_port,
            config.proxy.control_port,
            mitm_confdir(config),
            upstream=config.proxy.upstream,
        )
        manifest.mitm_mode = mode
        manifest.mitm_pid = getattr(mitm, "pid", None)
        controller = (
            deps.controller_factory
            or (lambda: MitmController(f"http://127.0.0.1:{config.proxy.control_port}"))
        )()
        progress("configuring the guest proxy + CA")
        trust = prepare_guest_network(
            session,
            controller,
            proxy_host=proxy_host,
            proxy_port=config.proxy.listen_port,
            confdir=mitm_confdir(config),
        )
        run.artifact("network/trust.json").write_text(
            json.dumps(dataclasses.asdict(trust), indent=2, default=str)
        )
        manifest.mitmproxy_version = _mitmproxy_version()

        def drive_once(*, launch: bool = True) -> Any:
            return run_drive_2x(
                machine,
                controller,
                bundle.bundle_id,
                load_drive_steps(config),
                run,
                config=config,
                session=session,
                launch=launch,
            )

        # A guest-side pcap across the drive. The HTTP proxy only sees traffic the
        # guest routes through it; UDP, QUIC and custom TCP never appear.
        # `network.capture` records them all, no CA needed (it runs for its whole
        # window, so drive and capture overlap in threads).
        pcap: dict[str, Any] = {}
        pcap_thread: threading.Thread | None = None
        if config.capture_seconds:
            pcap_thread = threading.Thread(
                target=lambda: pcap.update(_capture_guest(session, config.capture_seconds)),
                name="dokimos-guest-pcap",
                daemon=True,
            )
            pcap_thread.start()

        progress("driving the app")
        drive_completed = False
        app_verified = False
        drive_flows: list[dict] = []
        try:
            result = drive_once()
            if not result.flows:
                # A freshly-applied proxy is not always live by the app's first
                # request (configd republish); a running app also keeps its cached
                # proxy. Terminate, replug the NIC, and drive once more — this is
                # what reliably makes the capture non-empty on a fresh machine.
                progress("no drive traffic captured; replugging the NIC and re-driving")
                with contextlib.suppress(Exception):
                    session.call("apps.terminate", {"bundle_id": bundle.bundle_id})
                session.replug_network(settle=3.0)
                result = drive_once()
            drive_flows = list(result.flows)
            app_verified = True
            drive_completed = True
        except DriveAborted as exc:
            # Degrade, never abort: a target-side drive failure still yields
            # checks on the pre-abort state (matches the pipeline's policy).
            drive_flows = list(exc.flows)
            app_verified = bool(getattr(exc, "app_verified", False))
            manifest.drive_status = f"aborted: {exc}"[:280]
            run.artifact("screenshots/drive-abort.txt").write_text(
                f"{exc}\n  diagnosis: {exc.diagnosis}\n"
            )
            progress(f"drive aborted (degraded): {exc}")

        if pcap_thread is not None:
            pcap_thread.join(timeout=float(config.capture_seconds) + 30.0)
            _record_guest_capture(cli, machine, run, pcap)

        deep = None
        if config.frida_deep and drive_completed:
            deep = _frida_deep(
                cli,
                machine,
                session,
                bundle.bundle_id,
                bundle.binary_path.name,
                run,
                config,
                drive_once,
            )

        # `traffic_verified` records that the proxy observed the app's own
        # traffic during the drive (the CA canary is a separate signal in
        # network/trust.json).
        manifest.traffic_verified = bool(drive_flows)

        flush_preferences(session)
        after = (
            snapshot_container(session, container, run.artifact("storage/after.json"))
            if container
            else None
        )

        capabilities = {CAP_IPA, CAP_STORAGE, CAP_KEYCHAIN, CAP_GUEST, CAP_MITM}
        if app_verified:
            capabilities |= {CAP_APP, CAP_APP_LIVE}
        if source is not None:
            capabilities.add(CAP_SOURCE)
        ctx = CheckContext(
            run=run,
            ipa_path=ipa_path,
            binary_path=bundle.binary_path,
            plist_path=bundle.plist_path,
            bundle_id=bundle.bundle_id,
            provenance=provenance,
            mitm=controller,
            guest=session,
            container_path=container,
            snapshots={"before": before, "after": after},
            drive_flows=drive_flows,
            capabilities=frozenset(capabilities),
            source_root=source,
            sast_exclude=config.sast_exclude,
            bundle_components=bundle.components,
            archive_app_path=bundle.archive_app_path,
            drive_completed=drive_completed,
            url_scheme_fuzz=config.url_scheme_fuzz,
        )
        progress("running checks")
        outcomes = run_checks(checks(), ctx)
        if deep is not None and (deep.requests or deep.memory):
            outcomes = [*outcomes, _frida_outcome(deep)]
        return run_mod._write_assessment(
            run, manifest, ipa_path.stem, bundle, source, outcomes, vm_name=machine
        )
    except run_mod.RunAborted:
        raise
    except Exception as exc:  # noqa: BLE001 — abort after partial manifest
        run.write_manifest(manifest)
        detail = getattr(exc, "diagnosis", None)
        diagnosis = f"{exc} — {detail}" if detail else str(exc)
        raise run_mod.RunAborted(f"2.x run failed: {exc}", diagnosis=diagnosis) from exc


def _record_device(manifest: Any, session: VphoneSession, config: DokimosConfig) -> None:
    """Fill the environment manifest from the live 2.x guest (best effort).

    ``device.info`` carries the OS version/build, UDID and jailbreak posture
    that the 1.x manifest used to record; without this a 2.x report claims a
    blank device.
    """
    manifest.transport = "vphoned"
    manifest.guest_state = config.guest_state
    try:
        info = session.info()
    except Exception:  # noqa: BLE001 — metadata is never worth aborting a run
        return
    udid = info.get("udid")
    manifest.vm_udid = str(udid) if udid else None
    manifest.ios_version = _opt_text(info.get("ios_version"))
    manifest.ios_build = _opt_text(info.get("ios_build"))
    jailbreak = info.get("jailbreak") or {}
    detected = bool(jailbreak.get("jbroot")) or jailbreak.get("source") not in (
        None,
        "not detected",
    )
    manifest.variant = "jb" if detected else "non-jb"


def _opt_text(value: Any) -> str | None:
    return str(value) if value else None


def _mitmproxy_version() -> str | None:
    try:
        from importlib.metadata import version

        return version("mitmproxy")
    except Exception:  # noqa: BLE001 — a missing metadata entry is not fatal
        return None


def _app_pid(session: VphoneSession, bundle_id: str, binary_name: str) -> int | None:
    """The running app's pid, from the verified foreground (pid) or the table."""
    with contextlib.suppress(Exception):
        fg = session.foreground()
        if fg.bundle_id == bundle_id and fg.pid:
            return int(fg.pid)
    with contextlib.suppress(Exception):
        listing = session.call("processes.list", {"filter": binary_name, "limit": 20})
        for proc in listing.get("processes", []):
            pid = proc.get("pid")
            if isinstance(pid, int) and pid > 0:
                return pid
    return None


def _frida_deep(
    cli: VphoneCLI,
    machine: str,
    session: VphoneSession,
    bundle_id: str,
    binary_name: str,
    run: Any,
    config: DokimosConfig,
    drive_once: Any,
) -> Any:
    """Opt-in in-app capture: launch, attach, hook, re-drive, collect. Never fatal."""
    from dokimos.env.vphone2 import frida as v2frida

    if config.frida_server is None:
        progress("frida_deep is on but frida_server is unset; skipping deep mode")
        return None
    progress("frida deep mode: in-app capture")
    try:
        v2frida.ensure_frida_server(cli, machine, session, config.frida_server)
        # A wedged frida-server makes any of these block forever; every frida
        # step is bounded so deep mode degrades instead of hanging the run.
        device = v2frida.run_bounded(
            lambda: v2frida.connect(session), timeout=config.frida_timeout, what="connect"
        )
        with contextlib.suppress(Exception):
            session.call("apps.terminate", {"bundle_id": bundle_id})
        session.launch(bundle_id)
        time.sleep(1.0)
        pid = _app_pid(session, bundle_id, binary_name)
        if pid is None:
            raise v2frida.FridaError(
                f"app {bundle_id} is not running to attach",
                diagnosis="apps.launch did not yield a live pid",
            )
        deep = v2frida.capture_in_process(
            device, pid, drive=lambda: drive_once(launch=False), timeout=config.frida_timeout
        )
    except Exception as exc:  # noqa: BLE001 — deep mode is never fatal
        detail = getattr(exc, "diagnosis", None)
        diagnosis = f"{exc} — {detail}" if detail else str(exc)
        run.artifact("frida/ERROR.txt").write_text(
            f"{type(exc).__name__}: {exc}\n  diagnosis: {detail or ''}\n"
        )
        progress(f"frida deep mode failed (kept going): {diagnosis}")
        return None
    # The memory scan is best-effort: a scan failure must not discard the
    # request/keychain capture we already have.
    pid_after = _app_pid(session, bundle_id, binary_name)
    if pid_after is not None:
        try:
            deep.memory = v2frida.scan_memory(device, pid_after, timeout=config.frida_timeout)
        except Exception as exc:  # noqa: BLE001 — the scan is never fatal
            deep.errors.append(f"memory scan: {exc}")
            run.artifact("frida/scan-ERROR.txt").write_text(f"{type(exc).__name__}: {exc}\n")
            progress(f"frida memory scan failed (capture kept): {exc}")
    run.artifact("frida/captures.json").write_text(
        json.dumps(
            {
                "requests": deep.requests,
                "keychain": deep.keychain_ops,
                "errors": deep.errors,
                "hooks": deep.hooks,
                "bypass": deep.bypass,
                "memory_secrets": deep.memory,
            },
            indent=2,
        )
    )
    return deep


def _frida_outcome(deep: Any) -> Any:
    from dokimos.report.model import CheckOutcome, Finding

    hosts = sorted({str(r.get("url")) for r in deep.requests})
    mem = sum(len(v) for v in deep.memory.values())
    parts = [
        f"{len(deep.requests)} in-app request(s) before TLS",
        f"{len(deep.keychain_ops)} keychain op(s)",
        f"{mem} credential-shaped string(s) in memory",
    ]
    notes = (
        "Frida ran inside the app process: HTTP requests captured before TLS (so "
        "pinning does not hide them), keychain operations observed, and readable "
        "memory scanned for credential prefixes."
    )
    if deep.bypass:
        notes += (
            " TLS-trust bypass hooks installed: " + ", ".join(str(h) for h in deep.bypass) + "."
        )
    notes += " Review evidence/frida/captures.json."
    return CheckOutcome(
        "frida-deep",
        "In-app deep analysis (Frida): pre-TLS requests, keychain, memory",
        ("MASVS-NETWORK-2", "MASVS-STORAGE-2"),
        "ok",
        None,
        (
            Finding(
                id="frida-deep-1",
                check="frida-deep",
                title="In-app deep capture: " + "; ".join(parts),
                masvs_refs=("MASVS-NETWORK-2", "MASVS-STORAGE-2"),
                severity="info",
                status="needs-manual-review",
                evidence=(Path("evidence/frida/captures.json"),),
                notes=notes,
                preview="; ".join(hosts[:3]) or f"{mem} memory hits",
            ),
        ),
        mastg_refs=("MASTG-TEST-0385",),
    )


def _session_root(config: DokimosConfig) -> Path:
    return config.library_root or library_root(config.vphone_root)


def _rpc(config: DokimosConfig, machine: str) -> VphonedRPC:
    return VphonedRPC(socket_path(_session_root(config), machine))


def _session(config: DokimosConfig, machine: str) -> VphoneSession:
    return VphoneSession(_rpc(config, machine), name=machine)


def _capture_guest(session: VphoneSession, seconds: int) -> dict[str, Any]:
    """A guest-side packet capture for ``seconds``, or its error (best-effort)."""
    from dokimos.env.vphone2.net import capture_traffic

    try:
        return capture_traffic(session, seconds=float(seconds))
    except Exception as exc:  # noqa: BLE001 — packet evidence is best-effort
        return {"error": str(exc)[:300]}


def _record_guest_capture(cli: VphoneCLI, machine: str, run: Any, pcap: dict[str, Any]) -> None:
    """Pull the guest's drive-window pcap into evidence and record its summary."""
    remote = pcap.get("path")
    if isinstance(remote, str) and remote:
        with contextlib.suppress(Exception):
            cli.guest_pull(machine, remote, run.evidence / "network" / "drive-capture.pcap")
    run.artifact("network/capture.json").write_text(json.dumps(pcap, indent=2, default=str))


def _guest_ipv4(session: VphoneSession) -> str:
    """The guest's en0 IPv4, from device.network (NAT address)."""
    try:
        network = session.call("device.network")
    except Exception:  # noqa: BLE001 - caller tolerates an unknown guest IP
        return ""
    for address in network.get("addresses", []):
        text = str(address)
        if text.startswith("en0 ") and "." in text:
            return text.rsplit(" ", 1)[-1].strip()
    return ""


def _host_toward(guest_ip: str) -> str:
    """The host's address on the guest's NAT subnet (VZ NAT: the .1 of the /24)."""
    if not guest_ip or "." not in guest_ip:
        return "192.168.64.1"
    return guest_ip.rsplit(".", 1)[0] + ".1"
