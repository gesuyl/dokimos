"""Root CLI. Subcommands grow per phase; keep argparse-only (stdlib).

The guest-control substrate is vphone 2.x (`dokimos/env/vphone2`): `run` installs
and drives over the vphoned API. The 1.x golden-VM lifecycle (`env`) and the
SSH-based `install`/`attach` commands retired with the 1.x stack.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

import dokimos
from dokimos.config import load_config
from dokimos.host.preflight import run_preflight
from dokimos.host.render import render_json, render_text
from dokimos.host.runner import CommandRunner, LocalCommandRunner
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
        "--control",
        choices=["2x", "1x"],
        default=None,
        help="guest-control substrate: 2x (vphone 2.x vphoned API; default) | 1x (legacy)",
    )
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
    sub.add_parser(
        "coverage",
        help="Print the MASTG coverage matrix (registry refs + overlay) to stdout",
    )
    sub.add_parser("mcp", help="Run the dokimos MCP server (stdio)")
    return parser


def _cmd_preflight(json_out: bool = False, runner: CommandRunner | None = None) -> int:
    report = run_preflight(
        runner=runner or LocalCommandRunner(),
        expected_bundle_version=load_config().bundle_version_pin,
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
    if getattr(args, "control", None):
        cfg = replace(cfg, control=args.control)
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
    from dokimos.env.vphone2 import LaunchpadCLI
    from dokimos.env.vphone2 import frida as v2frida
    from dokimos.env.vphone2.fairplay import FairPlayError, decrypt_installed_app
    from dokimos.pipeline.drive2 import session_for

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
    if args.command == "preflight":
        return _cmd_preflight(args.json)
    if args.command == "intake":
        return _cmd_intake(args.ipa)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "decrypt":
        return _cmd_decrypt(args)
    if args.command == "coverage":
        return _cmd_coverage()
    if args.command == "mcp":
        return _cmd_mcp()
    return 0  # pragma: no cover - argparse enforces required subcommands
