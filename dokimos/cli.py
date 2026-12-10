"""Root CLI. Subcommands grow per phase; keep argparse-only (stdlib)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

import dokimos
from dokimos.config import DokimosConfig, load_config
from dokimos.env.guest import GuestError
from dokimos.env.lifecycle import (
    clean_assessments,
    clone_for_assessment,
    ensure_golden,
    launch_and_verify_golden,
)
from dokimos.env.provisioning import ProvisioningError
from dokimos.env.ssh import SshError
from dokimos.env.vphone_cli import VphoneCLI, VphoneError
from dokimos.evidence.retention import prune_runs
from dokimos.evidence.store import RunStoreBusy, runs_root
from dokimos.host.preflight import run_preflight
from dokimos.host.render import render_json, render_text
from dokimos.host.runner import CommandRunner, LocalCommandRunner
from dokimos.intake.provenance import inspect_ipa
from dokimos.pipeline.attach import AttachAborted, attach
from dokimos.pipeline.run import RunAborted, run_assessment

# Env-layer failures all raise with a `diagnosis` that says what to do about it.
# The CLI prints it instead of letting a raw traceback swallow it.
_ENV_ERRORS = (VphoneError, GuestError, ProvisioningError, SshError)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dokimos",
        description="Evidence-backed MSTG/MASTG-style iOS assessments on a vphone-cli VM.",
    )
    parser.add_argument("--version", action="version", version=dokimos.__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_pre = sub.add_parser(
        "preflight",
        help="Check host posture for the vphone-cli floor.",
    )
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
    p_env = sub.add_parser("env", help="Golden-VM lifecycle")
    env_sub = p_env.add_subparsers(dest="env_command", required=True)
    p_ensure = env_sub.add_parser("ensure", help="Build and verify the golden VM")
    p_ensure.add_argument("--export", action="store_true", help="Export the verified golden VM")
    env_sub.add_parser("verify", help="Launch the golden and check the supervisor contract")
    p_clone = env_sub.add_parser("clone", help="Clone golden for one assessment and boot it")
    p_clone.add_argument("app_label")
    p_prepare = env_sub.add_parser("prepare-app", help="Save a stopped VM with one IPA installed")
    p_prepare.add_argument("ipa", type=Path)
    p_prepare.add_argument("--allow-unsigned", action="store_true", help="accept unsigned IPAs")
    env_sub.add_parser("list", help="List dokimos VMs")
    p_clean = env_sub.add_parser("clean", help="Stop + delete assessment VMs")
    p_clean.add_argument("--include-golden", action="store_true")
    p_clean.add_argument(
        "--runs",
        action="store_true",
        help="prune gitignored run dirs instead of VMs (keep newest N; PINNED dirs survive)",
    )
    p_clean.add_argument("--keep", type=int, default=30, help="newest unpinned run dirs to keep")
    p_clean.add_argument(
        "--dry-run",
        action="store_true",
        help="preview which VMs or run directories would be removed",
    )
    p_install = sub.add_parser("install", help="Clone → intake → install → proxy-verify one IPA")
    p_install.add_argument("ipa", type=Path)
    p_install_vm = p_install.add_mutually_exclusive_group()
    p_install_vm.add_argument("--vm", help="reuse a running assessment VM instead of cloning")
    p_install_vm.add_argument(
        "--reuse-template", action="store_true", help="clone a template prepared for this exact IPA"
    )
    p_install.add_argument("--route", choices=["auto", "trollstore", "ldid"], default=None)
    p_install.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="accept unsigned IPAs for installation and record the opt-in in the manifest",
    )
    p_install.add_argument(
        "--clean",
        action="store_true",
        help="delete the assessment VM after success (default: keep for attach)",
    )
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
    p_run_vm = p_run.add_mutually_exclusive_group()
    p_run_vm.add_argument("--vm", help="reuse a running assessment VM instead of cloning")
    p_run_vm.add_argument(
        "--reuse-template", action="store_true", help="clone a template prepared for this exact IPA"
    )
    p_run.add_argument("--route", choices=["auto", "trollstore", "ldid"], default=None)
    p_run.add_argument(
        "--control",
        choices=["1x", "2x"],
        default=None,
        help="guest-control substrate: 1x (Frida/SSH) | 2x (vphone 2.x vphoned API)",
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
        help="delete the assessment VM after success (default: keep for attach)",
    )
    sub.add_parser(
        "coverage",
        help="Print the MASTG coverage matrix (registry refs + overlay) to stdout",
    )
    p_attach = sub.add_parser(
        "attach",
        help="Connection card for a run dir or VM name; default execs an interactive root SSH",
    )
    p_attach.add_argument("target", help="run dir (with manifest.json) or dokimos VM name")
    p_attach.add_argument(
        "--no-shell",
        action="store_true",
        help="print the connection card only — no interactive SSH session",
    )
    sub.add_parser("mcp", help="Run the dokimos MCP server (stdio)")
    return parser


def _cmd_preflight(json_out: bool = False, runner: CommandRunner | None = None) -> int:
    report = run_preflight(
        runner=runner or LocalCommandRunner(),
        expected_vphone_version=load_config().vphone_cli_version_pin,
    )
    print(render_json(report) if json_out else render_text(report))
    return 1 if report.verdict == "blocked" else 0


def _cmd_intake(ipa: Path) -> int:
    prov = inspect_ipa(ipa, LocalCommandRunner())
    payload = {**asdict(prov), "supported": prov.supported}
    print(json.dumps(payload, indent=2, default=str))
    return 0 if prov.supported else 1


def _cmd_env(args: argparse.Namespace) -> int:
    from dokimos.pipeline.install import InstallAborted, prepare_app_template

    cfg = load_config()
    vphone = VphoneCLI(version_pin=cfg.vphone_cli_version_pin)
    try:
        if args.env_command == "ensure":
            report = ensure_golden(vphone, cfg, export=args.export)
            print(f"golden ready: {report.name} ios={report.ios_version} variant={report.variant}")
            return 0
        if args.env_command == "verify":
            golden = launch_and_verify_golden(vphone, cfg)
            if golden.ok:
                print(f"golden contract OK: version={golden.version} protocol={golden.protocol}")
                return 0
            print("golden contract FAILED:", file=sys.stderr)
            for problem in golden.problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        if args.env_command == "clone":
            # clone outside a run dir: park logs under ./runs/_env/
            name, ip = clone_for_assessment(vphone, cfg, args.app_label, run_logs=Path("runs/_env"))
            print(f"{name} up at {ip}")
            return 0
        if args.env_command == "prepare-app":
            template = prepare_app_template(args.ipa, cfg, allow_unsigned=args.allow_unsigned)
            print(f"app template ready: {template}")
            return 0
        if args.env_command == "list":
            for vm in vphone.vm_list():
                print(f"{vm.name}  ios={vm.ios_version} variant={vm.variant}")
            return 0
        if args.env_command == "clean" and args.runs:
            # Run-dir retention: --runs
            # switches the target — NO VM stop/delete happens in this branch.
            base = runs_root().absolute()
            try:
                plan, doomed = prune_runs(base, keep=args.keep, dry_run=args.dry_run)
            except RunStoreBusy as exc:
                print(exc, file=sys.stderr)
                return 1
            verb = "would delete" if args.dry_run else "deleted"
            print(
                f"runs retention ({'dry-run' if args.dry_run else 'APPLIED'}, base {base}): "
                f"{len(plan.pinned)} pinned, {len(plan.kept)} kept, "
                f"{len(doomed)} {verb.replace('deleted', 'deletions')}"
            )
            for path in doomed:
                print(f"  {verb} {path.name}")
            return 0
        verb = "would remove" if args.dry_run else "removed"
        for name in clean_assessments(
            vphone,
            include_golden=args.include_golden,
            golden_name=cfg.golden_name,
            dry_run=args.dry_run,
        ):
            print(f"{verb} {name}")
        return 0
    except (InstallAborted, *_ENV_ERRORS) as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1


def _clean_vm(vm_name: str, cfg: DokimosConfig) -> bool:
    """`--clean` teardown shared by install and run: stop + delete the
    assessment VM named in the outcome. Prints the diagnosis and returns False
    on VphoneError — a teardown failure is never a traceback."""
    try:
        vphone = VphoneCLI(version_pin=cfg.vphone_cli_version_pin)
        vphone.vm_stop(vm_name)
        vphone.vm_delete(vm_name)
    except VphoneError as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return False
    return True


def _cmd_install(args: argparse.Namespace) -> int:
    from dokimos.pipeline.install import InstallAborted, run_install

    cfg = load_config()
    if args.route:
        cfg = replace(cfg, install_route=args.route)
    try:
        outcome = run_install(
            args.ipa,
            cfg,
            vm_name=args.vm,
            allow_unsigned=args.allow_unsigned,
            reuse_template=args.reuse_template,
        )
    except InstallAborted as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1
    print(f"run complete: {outcome.run_dir}")
    print(f"  manifest:  {outcome.manifest_path}")
    if args.clean:
        if not _clean_vm(outcome.vm_name, cfg):
            return 1
        print(f"  vm:        {outcome.vm_name} (stopped and deleted via --clean)")
    else:
        print(f"  vm:        {outcome.vm_name} at {outcome.guest_ip} (kept alive for attach)")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config()
    if args.route:
        cfg = replace(cfg, install_route=args.route)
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
            reuse_template=args.reuse_template,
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
        if not _clean_vm(outcome.vm_name, cfg):
            return 1
        print(f"  vm:        {outcome.vm_name} (stopped and deleted via --clean)")
    else:
        print(f"  vm:        {outcome.vm_name} (kept alive for attach)")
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


def _cmd_attach(args: argparse.Namespace) -> int:
    cfg = load_config()
    try:
        return attach(args.target, cfg, shell=not args.no_shell)
    # _ENV_ERRORS as a belt for any future seam the library forgets to wrap.
    except (AttachAborted, *_ENV_ERRORS) as exc:
        print(f"ABORTED: {exc}\n  diagnosis: {exc.diagnosis}", file=sys.stderr)
        return 1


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
    if args.command == "env":
        return _cmd_env(args)
    if args.command == "install":
        return _cmd_install(args)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "coverage":
        return _cmd_coverage()
    if args.command == "attach":
        return _cmd_attach(args)
    if args.command == "mcp":
        return _cmd_mcp()
    return 0  # pragma: no cover - argparse enforces required subcommands
