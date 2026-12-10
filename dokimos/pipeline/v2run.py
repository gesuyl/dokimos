"""Assess an IPA on the vphone 2.x substrate (``control=2x``).

Same product shape as ``pipeline.run`` (install -> drive -> checks -> report) and
the same check registry, but the guest is reached entirely through the vphoned
API: the storage snapshot, keychain and network come from ``env.vphone2``, the
drive from ``pipeline.drive2``. No SSH, no Frida.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
from pathlib import Path
from typing import Any

from dokimos.checks.context import (
    CAP_APP,
    CAP_APP_LIVE,
    CAP_DRIVE,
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
    LaunchpadCLI,
    VphonedRPC,
    VphoneSession,
    flush_preferences,
    install_ipa,
    locate_data_container,
    machines_root,
    prepare_guest_network,
    snapshot_container,
    socket_path,
)
from dokimos.evidence.store import RunStore, fresh_manifest
from dokimos.net.control import MitmController
from dokimos.net.process import ensure_mitm
from dokimos.pipeline import run as run_mod
from dokimos.pipeline.drive2 import run_drive_2x
from dokimos.pipeline.drive_contract import load_drive_steps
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
        provenance = inspect(ipa_path)
        manifest.vphone_cli_version = "vphone 2.x"
        manifest.vphone_cli_pin = config.bundle_version_pin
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

        cli = LaunchpadCLI()
        machine_info = cli.machine(machine)
        if machine_info is None and config.iphone_source and config.cloudos_source:
            progress(f"creating 2.x machine {machine} from its template")
            cli.vm_create(
                machine,
                iphone_source=config.iphone_source,
                cloudos_source=config.cloudos_source,
                device=config.device,
            )
            machine_info = cli.machine(machine)
        if machine_info is None:
            raise _abort(
                f"vphone 2.x machine {machine!r} not found",
                diagnosis=(
                    "create the machine in Launchpad (or `vm create`), or set "
                    "iphone_source/cloudos_source in dokimos.toml to create it from a template"
                ),
            )
        if not machine_info.running:
            progress(f"booting 2.x machine {machine}")
            cli.vm_start(machine, wait=True, timeout=300)
        manifest.vm_name = machine
        session = _session(config, machine)
        session.unlock()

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

        progress("driving the app")
        result = run_drive_2x(
            machine,
            controller,
            bundle.bundle_id,
            load_drive_steps(config),
            run,
            config=config,
            session=session,
        )
        if not result.flows:
            # A freshly-applied proxy is not always live by the app's first
            # request (configd republish); a running app also keeps its cached
            # proxy. Terminate, replug the NIC, and drive once more — this is
            # what reliably makes the capture non-empty on a fresh machine.
            progress("no drive traffic captured; replugging the NIC and re-driving")
            with contextlib.suppress(Exception):
                session.call("apps.terminate", {"bundle_id": bundle.bundle_id})
            session.replug_network(settle=3.0)
            result = run_drive_2x(
                machine,
                controller,
                bundle.bundle_id,
                load_drive_steps(config),
                run,
                config=config,
                session=session,
            )

        flush_preferences(session)
        after = (
            snapshot_container(session, container, run.artifact("storage/after.json"))
            if container
            else None
        )

        capabilities = {
            CAP_IPA,
            CAP_APP,
            CAP_APP_LIVE,
            CAP_STORAGE,
            CAP_KEYCHAIN,
            CAP_MITM,
            CAP_DRIVE,
        }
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
            drive_flows=result.flows,
            capabilities=frozenset(capabilities),
            source_root=source,
            sast_exclude=config.sast_exclude,
            bundle_components=bundle.components,
            archive_app_path=bundle.archive_app_path,
            drive_completed=True,
        )
        progress("running checks")
        outcomes = run_checks(checks(), ctx)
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


def _session(config: DokimosConfig, machine: str) -> VphoneSession:
    root = config.vphone_root / "machines" if config.vphone_root is not None else machines_root()
    return VphoneSession(VphonedRPC(socket_path(root, machine)), name=machine)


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
