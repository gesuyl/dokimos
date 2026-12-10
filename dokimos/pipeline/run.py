"""Orchestrate static and 2.x-backed assessments and write findings and evidence.

The guest-control substrate is vphone 2.x (`dokimos/pipeline/v2run.py`); the 1.x
Frida/SSH pipeline retired with the 1.x stack. Static runs stay VM-free.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from dokimos.agent.render import write_base_report
from dokimos.checks.context import CAP_IPA, CAP_SOURCE, CheckContext
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.config import DokimosConfig
from dokimos.evidence.store import EnvironmentManifest, RunDir, RunStore, fresh_manifest
from dokimos.intake.extract import ExtractedBundle
from dokimos.progress import progress
from dokimos.report.model import CheckOutcome
from dokimos.report.render import render_findings_json, render_report_md


class RunAborted(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def _default_inspect() -> Callable[..., Any]:
    from dokimos.intake.provenance import inspect_ipa

    return inspect_ipa


def _default_extract() -> Callable[..., Any]:
    from dokimos.intake.extract import extract_bundle

    return extract_bundle


def _default_checks() -> Any:
    # Reads THIS module's global at call time, so a monkeypatched
    # dokimos.pipeline.run.CHECKS is what runs.
    return CHECKS


@dataclass
class RunDeps:
    """Injectable seams. Fields left as `None` resolve to the real callables
    lazily at use time. The 1.x-only fields are retained so existing callers that
    still pass them do not break; the 2.x path uses only ``inspect``/``extract``/
    ``checks``/``controller_factory``."""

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
        if config.control != "2x":
            raise RunAborted(
                f"control={config.control!r} is not supported",
                diagnosis="the 1.x guest-control stack was retired; use control=2x (vphone 2.x)",
            )
        from dokimos.pipeline import v2run

        return v2run.run_assessment_2x(
            ipa_path,
            config,
            store,
            allow_unsigned=allow_unsigned,
            source=source,
            deps=deps,
            vm_name=vm_name,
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


def _diagnosis_of(exc: Exception) -> str:
    detail = getattr(exc, "diagnosis", None)
    return f"{exc} — {detail}" if detail else str(exc)
