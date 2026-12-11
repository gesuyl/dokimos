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
        "status", help="Report provisioning readiness (app, Host Setup, bundle, machine)."
    )
    p_vm_status.add_argument("name", nargs="?", help="a machine to report on")
    p_vm_status.add_argument(
        "--no-verify",
        dest="verify",
        action="store_false",
        help="read-only: skip `bundle verify` (which re-arms the VM AMFI allowlist)",
    )
    p_vm_create = vm_sub.add_parser(
        "create", help="Provision the host (app + bundle) and create + boot a machine."
    )
    p_vm_create.add_argument("name", nargs="?", help="machine name (default: golden_name)")
    p_vm_create.add_argument("--device", help="device model (default: config device)")
    p_vm_create.add_argument("--bundle", help="Core Bundle version (default: bundle_version_pin)")
    p_vm_create.add_argument("--preset", help="a Launchpad preset name or preset plist path")
    p_vm_create.add_argument(
        "--recreate", action="store_true", help="stop and delete an existing machine first"
    )
    p_vm_create.add_argument(
        "-v", "--verbose", action="store_true", help="stream the raw create log (no live window)"
    )
    p_vm_create.add_argument(
        "-q", "--quiet", action="store_true", help="live status only; no rolling log tail"
    )
    p_vm_setup = vm_sub.add_parser(
        "setup",
        help="Provision the host only (app + Host Setup + Core Bundle); no machine.",
    )
    p_vm_setup.add_argument("--bundle", help="Core Bundle version (default: bundle_version_pin)")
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
        expected_bundle_version=cfg.bundle_version_pin,
        frida_deep=cfg.frida_deep,
    )
    print(render_json(report) if json_out else render_text(report))
    return 1 if report.verdict == "blocked" else 0


def _cmd_intake(ipa: Path) -> int:
    prov = inspect_ipa(ipa, LocalCommandRunner())
    payload = {**asdict(prov), "supported": prov.supported}
    print(json.dumps(payload, indent=2, default=str))
    return 0 if prov.supported else 1


def _clean_vm(vm_name: str) -> bool:
    """`--clean`: stop and delete the 2.x machine named in the outcome."""
    from dokimos.env.vphone2 import LaunchpadCLI

    try:
        cli = LaunchpadCLI()
        cli.vm_stop(vm_name)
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
        if not _clean_vm(outcome.vm_name):
            return 1
        print(f"  vm:        {outcome.vm_name} (stopped and deleted via --clean)")
    else:
        print(f"  vm:        {outcome.vm_name} (kept alive for attach)")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    from dokimos.env.vphone2 import LaunchpadCLI, find_launchpad_cli
    from dokimos.env.vphone2 import frida as v2frida
    from dokimos.env.vphone2.fairplay import FairPlayError, decrypt_installed_app
    from dokimos.pipeline.drive2 import session_for

    if find_launchpad_cli() is None:
        print(
            "vphone-launchpad is not installed; run `dokimos vm setup`",
            file=sys.stderr,
        )
        return 1
    cfg = load_config()
    machine = args.vm or cfg.golden_name
    cli = LaunchpadCLI()
    info = cli.machine(machine)
    if info is None:
        print(f"machine {machine!r} not found", file=sys.stderr)
        return 1
    if not info.running:
        cli.vm_start(machine, wait=True, timeout=300)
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


_TIER_LABELS = {"launchpad-app": "launchpad app", "host-setup": "host setup", "bundle": "bundle"}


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


def _create_summary(raw: str) -> str | None:
    """A one-line summary from the create JSON: the template and total time."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    parts: list[str] = []
    if data.get("template"):
        parts.append(f"template {data['template']}")
    steps = data.get("steps")
    if isinstance(steps, list):
        total = sum(int(s.get("seconds", 0)) for s in steps if isinstance(s, dict))
        if total:
            parts.append(f"{total // 60}m{total % 60:02d}s")
    return " · ".join(parts) or None


def _cmd_vm_status(name: str | None, *, verify: bool = True) -> int:
    from dokimos.env.vphone2 import LaunchpadCLI
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.provision import host_status

    cfg = load_config()
    machine_name = name or cfg.golden_name
    preflight = run_preflight(
        runner=LocalCommandRunner(),
        expected_bundle_version=cfg.bundle_version_pin,
        frida_deep=cfg.frida_deep,
    )
    report = host_status(bundle_version=cfg.bundle_version_pin)
    cli = LaunchpadCLI()
    machine = None
    with contextlib.suppress(Exception):
        machine = cli.machine(machine_name)

    # `bundle verify` is the only thing that can see (and re-arm) the AMFI
    # allowlist — it patches amfid in memory, so a reboot or an app reinstall
    # silently drops it while every other check still reads ready.
    verify_row: tuple[Status, str, str, str | None] | None = None
    if verify and report.ok and cfg.bundle_version_pin:
        try:
            verified = cli.bundle_verify(cfg.bundle_version_pin)
            state = (
                verified.get("preflight", "unknown") if isinstance(verified, dict) else "unknown"
            )
            verify_row = (
                "pass" if state == "passed" else "fail",
                "host verify",
                f"bundle {cfg.bundle_version_pin} verified (preflight {state})",
                None,
            )
        except Vphone2Error as exc:
            verify_row = ("fail", "host verify", f"bundle verify failed: {exc}", None)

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
    """Tiers 1 + 2 only: install the app, open it for Host Setup, pin the bundle.

    The same code path `vm create` runs first, stopped before a machine exists.
    """
    from dokimos.env.vphone2.provision import provision_host

    cfg = load_config()
    bundle = args.bundle or cfg.bundle_version_pin
    styler = Styler(use_colour())
    report = provision_host(
        bundle_version=bundle,
        repo=cfg.launchpad_repo,
        version=cfg.launchpad_version,
        asset=cfg.launchpad_asset_url,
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


def _cmd_vm_create(args: argparse.Namespace) -> int:
    from dokimos.env.vphone2 import LaunchpadCLI
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.provision import provision_host

    cfg = load_config()
    name = args.name or cfg.golden_name
    bundle = args.bundle or cfg.bundle_version_pin
    styler = Styler(use_colour())
    print(styler.heading(f"dokimos vm create   {name}"))
    print()
    report = provision_host(
        bundle_version=bundle,
        repo=cfg.launchpad_repo,
        version=cfg.launchpad_version,
        asset=cfg.launchpad_asset_url,
    )
    _render_provision(report, styler=styler)
    blocker = report.first_blocker
    if blocker is not None:
        print(f"provisioning blocked at {blocker.tier}", file=sys.stderr)
        return 1

    cli = LaunchpadCLI()
    try:
        existing = cli.machine(name)
    except Vphone2Error as exc:
        print(f"ABORTED: {exc}", file=sys.stderr)
        return 1
    if existing is not None and args.recreate:
        print(f"recreating machine {name}")
        cli.vm_stop(name)
        cli.vm_delete(name)
        existing = None
    if existing is None:
        print(f"creating machine {name} (download -> patch -> DFU restore -> CFW -> first boot)")
        live = StageLog(
            sys.stderr, stages=CREATE_STAGES, tail=0 if args.quiet else 6, enabled=not args.verbose
        )
        try:
            raw = cli.vm_create(
                name,
                iphone_source=cfg.iphone_source,
                cloudos_source=cfg.cloudos_source,
                device=args.device or cfg.device,
                preset=args.preset,
                live=live,
            )
        except Vphone2Error as exc:
            print(f"ABORTED: {exc}", file=sys.stderr)
            return 1
        if args.verbose:
            if raw:
                print(raw, end="" if raw.endswith("\n") else "\n")
        else:
            summary = _create_summary(raw)
            if summary:
                print(styler.dim(f"  {summary}"))
        existing = cli.machine(name)
    if existing is None:
        print(
            f"machine {name} was not created; read `vphone-launchpad-cli vm log {name}`",
            file=sys.stderr,
        )
        return 1
    if not existing.running:
        print(f"booting machine {name} (waiting for vphoned)")
        cli.vm_start(name, wait=True, timeout=300)
    print()
    print(styler.bold(f"machine {name} is ready"))
    print(styler.dim(f"  next: dokimos run --vm {name} app.ipa"))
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
            return _cmd_vm_create(args)
        if args.command == "coverage":
            return _cmd_coverage()
        if args.command == "mcp":
            return _cmd_mcp()
    except KeyboardInterrupt:
        print("\nABORTED: interrupted", file=sys.stderr)
        return 130
    return 0  # pragma: no cover - argparse enforces required subcommands
