"""Root CLI. Subcommands grow per phase; keep argparse-only (stdlib).

The guest-control substrate is vphone 2.x (`dokimos/env/vphone2`): `run` installs
and drives over the vphoned API. The 1.x golden-VM lifecycle (`env`) and the
SSH-based `install`/`attach` commands retired with the 1.x stack.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import dokimos
from dokimos.config import load_config
from dokimos.host.live import CREATE_STAGES, StageLog
from dokimos.host.preflight import run_preflight
from dokimos.host.render import render_json, render_text
from dokimos.host.runner import CommandRunner, LocalCommandRunner
from dokimos.host.style import Status, Styler, status_for, use_colour
from dokimos.intake.provenance import inspect_ipa
from dokimos.pipeline.run import RunAborted, run_assessment


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dokimos",
        description="Evidence-backed MSTG/MASTG-style iOS assessments on a vphone 2.x VM.",
    )
    parser.add_argument("--version", action="version", version=dokimos.__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_pre = sub.add_parser("preflight", help="Check host posture for the vphone 2.x floor.")
    p_pre.add_argument(
        "--json",
        action="store_true",
        help="emit the report as JSON instead of the terminal verdict",
    )
    p_intake = sub.add_parser(
        "intake",
        help="Inspect an IPA's signing provenance and encryption",
    )
    p_intake.add_argument("ipa", type=Path)
    p_run = sub.add_parser(
        "run",
        help="Assess one IPA end to end: install → drive → checks → report",
    )
    p_run.add_argument("ipa", type=Path)
    p_run.add_argument(
        "--static-only",
        action="store_true",
        help="run static checks on an unencrypted arm64 IPA without a VM",
    )
    p_run.add_argument("--vm", help="the vphone 2.x machine to reuse")
    p_run.add_argument(
        "--source",
        type=Path,
        help="source checkout to scan (records its git HEAD; source checks run)",
    )
    p_run.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="accept unsigned IPAs for VM installation and record the opt-in in the manifest",
    )
    p_run.add_argument(
        "--clean",
        action="store_true",
        help="delete the 2.x machine after success (default: keep for attach)",
    )
    p_decrypt = sub.add_parser(
        "decrypt",
        help="FairPlay-decrypt an installed App Store app's main binary (needs Frida)",
    )
    p_decrypt.add_argument("--vm", help="the vphone 2.x machine")
    p_decrypt.add_argument("--bundle", required=True, help="bundle id of the installed app")
    p_decrypt.add_argument("-o", "--out", required=True, type=Path, help="output binary path")
    p_vm = sub.add_parser("vm", help="Provision and manage the vphone 2.x machine.")
    vm_sub = p_vm.add_subparsers(dest="vm_command", required=True)
    p_vm_status = vm_sub.add_parser(
        "status", help="Report provisioning readiness (bundle, host policy, machine)."
    )
    p_vm_status.add_argument("name", nargs="?", help="a machine to report on")
    p_vm_status.add_argument(
        "--no-verify",
        dest="verify",
        action="store_false",
        help="read-only: skip the `host verify` AMFI re-arm",
    )
    p_vm_create = vm_sub.add_parser(
        "create", help="Provision the host (bundle + AMFI) and create + boot a machine."
    )
    p_vm_create.add_argument("name", nargs="?", help="machine name (default: golden_name)")
    p_vm_create.add_argument("--device", help="device model (default: config device)")
    p_vm_create.add_argument("--bundle", help="Core Bundle version (default: bundle_version)")
    p_vm_create.add_argument("--preset", help="a vphone-cli preset name or preset plist path")
    p_vm_create.add_argument(
        "--recreate", action="store_true", help="stop and delete an existing machine first"
    )
    p_vm_create.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print each stage marker plainly as it happens (no live window)",
    )
    p_vm_create.add_argument(
        "-q", "--quiet", action="store_true", help="live status only; no rolling log tail"
    )
    p_vm_setup = vm_sub.add_parser(
        "setup",
        help="Provision the host only (Core Bundle + AMFI); no machine.",
    )
    p_vm_setup.add_argument("--bundle", help="Core Bundle version (default: bundle_version)")
    p_vm_prefetch = vm_sub.add_parser(
        "prefetch", help="Download the pinned IPSWs into the shared cache (no build)."
    )
    p_vm_prefetch.add_argument(
        "--connections",
        type=int,
        help="range connections per IPSW (default: the ipsw_connections config)",
    )
    p_mitm = sub.add_parser("mitm", help="Manage the Dokimos capture proxy (mitmdump).")
    mitm_sub = p_mitm.add_subparsers(dest="mitm_command", required=True)
    mitm_sub.add_parser(
        "stop",
        help="Stop a Dokimos mitmproxy left running (e.g. by a retired worktree).",
    )
    sub.add_parser(
        "coverage",
        help="Print the MASTG coverage matrix (registry refs + overlay) to stdout",
    )
    sub.add_parser("mcp", help="Run the dokimos MCP server (stdio)")
    return parser


def _cmd_preflight(json_out: bool = False, runner: CommandRunner | None = None) -> int:
    cfg = load_config()
    report = run_preflight(
        runner=runner or LocalCommandRunner(),
        expected_bundle_version=cfg.bundle_version,
        frida_deep=cfg.frida_deep,
    )
    print(render_json(report) if json_out else render_text(report))
    return 1 if report.verdict == "blocked" else 0


def _cmd_intake(ipa: Path) -> int:
    prov = inspect_ipa(ipa, LocalCommandRunner())
    payload = {**asdict(prov), "supported": prov.supported}
    print(json.dumps(payload, indent=2, default=str))
    return 0 if prov.supported else 1


def _library_root(cfg: Any) -> Path:
    """The one machine library root the CLI creates in and waits on.

    ``cfg.library_root`` wins; otherwise it follows ``cfg.vphone_root`` (which
    already folds in ``$VPHONE_ROOT``). Keeping every caller on this one value
    stops `vm create` from building a machine somewhere the wait never polls.
    """
    from dokimos.env.vphone2.bundle import library_root

    return cfg.library_root or library_root(cfg.vphone_root)


def _vphone_cli(cfg: Any) -> Any:
    """The direct `vphone-cli` driver for the configured Core Bundle, or None.

    None means the bundle is not configured or not on disk; every caller turns
    that into a diagnosis pointing at `dokimos vm setup`.
    """
    from dokimos.env.vphone2.bundle import bundle_executable, bundle_path
    from dokimos.env.vphone2.vphone import VphoneCLI

    if not cfg.bundle_version:
        return None
    bundle = bundle_path(cfg.bundle_version)
    # Test the executable, not just the bundle directory: a half-extracted
    # bundle must not reach subprocess.run and traceback out of a command.
    if not bundle_executable(bundle, "vphone-cli").is_file():
        return None
    return VphoneCLI(
        bundle, library_root=_library_root(cfg), download_connections=cfg.ipsw_connections
    )


def _wait_for_vphoned(cfg: Any, machine: str, *, timeout: float = 300.0) -> bool:
    """Poll the machine's `vphone.sock` until vphoned answers."""
    from dokimos.env.vphone2.machine import socket_path
    from dokimos.env.vphone2.rpc import VphonedRPC
    from dokimos.env.vphone2.session import wait_for_guest

    return wait_for_guest(VphonedRPC(socket_path(_library_root(cfg), machine)), timeout=timeout)


def _clean_vm(cfg: Any, vm_name: str) -> bool:
    """`--clean`: stop and delete the 2.x machine named in the outcome."""
    cli = _vphone_cli(cfg)
    if cli is None:
        print("the vphone Core Bundle is not installed", file=sys.stderr)
        return False
    try:
        with contextlib.suppress(Exception):
            cli.vm_stop(vm_name)  # already stopped is not a teardown failure
        cli.vm_delete(vm_name)
    except Exception as exc:  # noqa: BLE001 — a teardown failure is never a traceback
        print(f"ABORTED: {exc}", file=sys.stderr)
        return False
    return True


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config()
    try:
        outcome = run_assessment(
            args.ipa,
            cfg,
            static_only=args.static_only,
            allow_unsigned=args.allow_unsigned,
            vm_name=args.vm,
            source=args.source,
        )
    except RunAborted as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1
    incomplete = outcome.vm_name is None and bool(outcome.incomplete_reasons)
    completion = "incomplete" if incomplete else "complete"
    print(f"run {completion}: {outcome.run_dir}")
    print(f"  report:    {outcome.report_path}")
    print(f"  findings:  {outcome.findings_path}")
    for reason in outcome.incomplete_reasons:
        print(f"  incomplete: {reason}", file=sys.stderr)
    if outcome.vm_name is None:
        print("  vm:        none (static-only)")
        return 2 if incomplete else 0
    if args.clean:
        if not _clean_vm(cfg, outcome.vm_name):
            return 1
        print(f"  vm:        {outcome.vm_name} (stopped and deleted via --clean)")
    else:
        print(f"  vm:        {outcome.vm_name} (kept alive for attach)")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    from dokimos.env.vphone2 import frida as v2frida
    from dokimos.env.vphone2.bundle import bundle_path
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.fairplay import FairPlayError, decrypt_installed_app
    from dokimos.env.vphone2.host_policy import arm_amfi
    from dokimos.pipeline.drive2 import session_for

    cfg = load_config()
    version = cfg.bundle_version
    cli = _vphone_cli(cfg)
    if cli is None or not version:
        print(
            "the vphone Core Bundle is not installed; run `dokimos vm setup`",
            file=sys.stderr,
        )
        return 1
    machine = args.vm or cfg.golden_name
    info = cli.machine(machine)
    if info is None:
        print(f"machine {machine!r} not found", file=sys.stderr)
        return 1
    if not info.running:
        library_root = _library_root(cfg)
        try:
            # Admission is an in-memory amfid patch lost on reboot, so arm before
            # this detached boot too — not just in the create pipeline.
            arm_amfi(bundle_path(version), cli)
        except Vphone2Error as exc:
            print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
            return 1
        cli.vm_launch_detached(machine, log_path=library_root / machine / "dokimos-launch.log")
        if not _wait_for_vphoned(cfg, machine):
            print(f"machine {machine!r} did not come up", file=sys.stderr)
            return 1
    session = session_for(machine, cfg)
    try:
        if cfg.frida_server is not None:
            v2frida.ensure_frida_server(cli, machine, session, cfg.frida_server)
        device = v2frida.connect(session)
        out = decrypt_installed_app(session, device, args.bundle, args.out)
    except (FairPlayError, v2frida.FridaError) as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1
    print(f"decrypted: {out}")
    return 0


def _cmd_coverage() -> int:
    from dokimos.mastg.matrix import CoverageIntegrityError, coverage_md_from_registry

    try:
        print(coverage_md_from_registry())
    except CoverageIntegrityError as exc:
        print(f"ABORTED: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_mcp() -> int:
    from dokimos.mcp.server import serve

    serve()
    return 0


_TIER_LABELS = {"bundle": "bundle", "host-policy": "host policy"}


def _tier_rows(outcomes: Any) -> list[tuple[Status, str, str, str | None]]:
    rows: list[tuple[Status, str, str, str | None]] = []
    for outcome in outcomes:
        label = _TIER_LABELS.get(outcome.tier, outcome.tier.replace("-", " "))
        rows.append(("pass" if outcome.ok else "fail", label, outcome.detail, outcome.remediation))
    return rows


def _print_rows(rows: list[tuple[Status, str, str, str | None]], *, styler: Styler) -> None:
    width = max((len(label) for _, label, _, _ in rows), default=0)
    for status, label, detail, remediation in rows:
        print(styler.row(status, label, detail, width=width))
        if remediation:
            print(styler.fix(remediation))


def _render_provision(report: Any, *, styler: Styler) -> None:
    _print_rows(_tier_rows(report.outcomes), styler=styler)


def _cmd_vm_status(name: str | None, *, verify: bool = True) -> int:
    from dokimos.env.vphone2.bundle import bundle_path
    from dokimos.env.vphone2.host_policy import arm_amfi
    from dokimos.env.vphone2.provision import host_status

    cfg = load_config()
    machine_name = name or cfg.golden_name
    preflight = run_preflight(
        runner=LocalCommandRunner(),
        expected_bundle_version=cfg.bundle_version,
        frida_deep=cfg.frida_deep,
    )
    report = host_status(bundle_version=cfg.bundle_version)
    cli = _vphone_cli(cfg)
    machine = None
    if cli is not None:
        with contextlib.suppress(Exception):
            machine = cli.machine(machine_name)

    # Arming AMFI is the only thing that makes `vphone-vm` launchable right now
    # — it patches amfid in memory, so a reboot drops it while every other check
    # still reads ready. `--no-verify` skips the arm for a read-only report.
    verify_row: tuple[Status, str, str, str | None] | None = None
    if verify and report.ok and cli is not None and cfg.bundle_version:
        try:
            verdict = arm_amfi(bundle_path(cfg.bundle_version), cli)
            verify_row = ("pass", "host verify", f"AMFI armed ({verdict.strip()[:60]})", None)
        except Exception as exc:  # noqa: BLE001 — a failed arm is a row, not a traceback
            verify_row = ("fail", "host verify", f"AMFI arm failed: {exc}", None)

    styler = Styler(use_colour())
    rows: list[tuple[Status, str, str, str | None]] = [
        (status_for(preflight.verdict), "host", preflight.verdict, None)
    ]
    for result in preflight.results:
        if result.status != "pass":
            label = f"host · {result.name.replace('-', ' ')}"
            rows.append((result.status, label, result.detail, result.remediation))
    rows.extend(_tier_rows(report.outcomes))
    if verify_row is not None:
        rows.append(verify_row)
    if machine is None:
        rows.append(
            (
                "fail",
                "machine",
                f"{machine_name} does not exist",
                f"`dokimos vm create {machine_name}`",
            )
        )
    else:
        state = "running" if machine.running else machine.state
        rows.append(("pass", "machine", f"{machine_name} ({state})", None))

    _print_rows(rows, styler=styler)

    verify_ok = verify_row is None or verify_row[0] == "pass"
    ready = preflight.verdict != "blocked" and report.ok and machine is not None and verify_ok
    print()
    if ready:
        print(styler.dim(f"  ready — next: dokimos run --vm {machine_name} app.ipa"))
    else:
        print(styler.dim("  not ready — resolve the FAIL items above"))
    return 0 if ready else 1


def _cmd_vm_setup(args: argparse.Namespace) -> int:
    """Acquire the Core Bundle, then grant the host policy. No machine.

    The same code path `vm create` runs first, stopped before a machine exists.
    """
    from dokimos.env.vphone2.provision import provision_host

    cfg = load_config()
    bundle = args.bundle or cfg.bundle_version
    styler = Styler(use_colour())
    report = provision_host(
        bundle_version=bundle,
        repo=cfg.vphone_repo,
        asset_url=cfg.bundle_asset_url,
    )
    _render_provision(report, styler=styler)
    blocker = report.first_blocker
    if blocker is not None:
        print(f"provisioning blocked at {blocker.tier}", file=sys.stderr)
        return 1
    print()
    print(styler.bold("host is ready"))
    print(styler.dim("  next: dokimos vm create <name>   (then: dokimos vm status)"))
    return 0


def _cmd_vm_prefetch(args: argparse.Namespace) -> int:
    """Warm the shared IPSW cache so a later `vm create` skips the download."""
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.prefetch import ipsw_cache, prefetch

    cfg = load_config()
    cache_dir = ipsw_cache(cfg.vphone_root)  # the root `fw prepare` itself uses
    styler = Styler(use_colour())
    sources = [s for s in (cfg.iphone_source, cfg.cloudos_source) if s]
    if not sources:
        print("no IPSW sources configured (iphone_source/cloudos_source)", file=sys.stderr)
        return 1
    print(styler.heading("dokimos vm prefetch"))
    print()
    try:
        paths = prefetch(
            sources,
            cache_dir=cache_dir,
            connections=args.connections or cfg.ipsw_connections,
            on_line=lambda line: print(styler.dim(f"  {line}")),
        )
    except Vphone2Error as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1
    print()
    total = sum(path.stat().st_size for path in paths if path.is_file())
    print(styler.bold(f"IPSW cache warm: {total / 1e9:.1f} GB in {cache_dir}"))
    return 0


def _cmd_vm_create(args: argparse.Namespace) -> int:
    from dokimos.env.vphone2.bundle import bundle_path
    from dokimos.env.vphone2.create import CreateRunner
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.host_policy import arm_amfi
    from dokimos.env.vphone2.provision import provision_host
    from dokimos.env.vphone2.vphone import VphoneCLI

    cfg = load_config()
    name = args.name or cfg.golden_name
    bundle_version = args.bundle or cfg.bundle_version
    library_root = _library_root(cfg)
    styler = Styler(use_colour())
    print(styler.heading(f"dokimos vm create   {name}"))
    print()
    report = provision_host(
        bundle_version=bundle_version,
        repo=cfg.vphone_repo,
        asset_url=cfg.bundle_asset_url,
    )
    blocker = report.first_blocker
    if blocker is not None:
        _render_provision(report, styler=styler)  # silent when there is nothing to fix
        print(f"provisioning blocked at {blocker.tier}", file=sys.stderr)
        return 1
    if not bundle_version:
        print("no Core Bundle version configured", file=sys.stderr)
        return 1

    bundle = bundle_path(bundle_version)
    cli = VphoneCLI(bundle, library_root=library_root, download_connections=cfg.ipsw_connections)
    existing = None
    with contextlib.suppress(Vphone2Error):
        existing = cli.machine(name)
    if existing is not None and args.recreate:
        print(f"recreating machine {name}")
        with contextlib.suppress(Exception):
            cli.vm_stop(name)  # already stopped is not a failure
            cli.vm_delete(name)
        existing = None

    live: StageLog | None = None
    template_id: str | None = None
    if existing is None:
        live = StageLog(
            sys.stderr, stages=CREATE_STAGES, tail=0 if args.quiet else 6, enabled=not args.verbose
        )
        result = CreateRunner(cli, bundle=bundle, library_root=library_root, live=live).run(
            name,
            iphone_source=cfg.iphone_source,
            cloudos_source=cfg.cloudos_source,
            device=args.device or cfg.device,
            preset=args.preset or "standard",
        )
        if not result.ok:
            live.finish()
            detail = f": {result.detail}" if result.detail else ""
            print(f"ABORTED: create failed at {result.failed_stage}{detail}", file=sys.stderr)
            return 1
        template_id = result.template_id
    elif not existing.running:
        # An existing but stopped machine: boot it (the same detached launch the
        # create pipeline uses) so the wait below has vphoned to answer. A reboot
        # dropped the in-memory AMFI admission, so arm it immediately before boot.
        print(f"booting machine {name} (waiting for vphoned)")
        try:
            arm_amfi(bundle, cli)
        except Vphone2Error as exc:
            print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
            return 1
        cli.vm_launch_detached(name, log_path=library_root / name / "dokimos-launch.log")

    if not _wait_for_vphoned(cfg, name):
        if live is not None:
            live.finish()
        print(
            f"machine {name} did not answer on vphone.sock; retry `dokimos vm status {name}`",
            file=sys.stderr,
        )
        return 1
    if live is not None:
        live.finish()  # ticks the last stage and drops the tail
    print()
    print(styler.bold(f"machine {name} is ready"))
    print(styler.dim(f"  {library_root / name}"))
    if template_id:
        template = library_root / ".templates" / template_id
        print(styler.dim(f"  template {template_id}  ({template})"))
    return 0


def _cmd_mitm_stop() -> int:
    from dokimos.net.process import stop_mitm

    pids = stop_mitm()
    if not pids:
        print("no Dokimos mitmproxy is running")
        return 0
    print(f"stopped Dokimos mitmproxy: {', '.join(str(pid) for pid in pids)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits internally: 0 for --version/--help, 2 for parse errors.
        # main() returns int instead of propagating, so convert (sys.exit
        # semantics: None -> 0, str -> message on stderr with status 1).
        if isinstance(exc.code, int):
            return exc.code
        if exc.code is None:
            return 0
        print(exc.code, file=sys.stderr)
        return 1
    try:
        if args.command == "preflight":
            return _cmd_preflight(args.json)
        if args.command == "intake":
            return _cmd_intake(args.ipa)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "decrypt":
            return _cmd_decrypt(args)
        if args.command == "vm":
            if args.vm_command == "status":
                return _cmd_vm_status(args.name, verify=args.verify)
            if args.vm_command == "setup":
                return _cmd_vm_setup(args)
            if args.vm_command == "prefetch":
                return _cmd_vm_prefetch(args)
            return _cmd_vm_create(args)
        if args.command == "mitm":
            return _cmd_mitm_stop()
        if args.command == "coverage":
            return _cmd_coverage()
        if args.command == "mcp":
            return _cmd_mcp()
    except KeyboardInterrupt:
        print("\nABORTED: interrupted", file=sys.stderr)
        return 130
    return 0  # pragma: no cover - argparse enforces required subcommands
