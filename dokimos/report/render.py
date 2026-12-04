"""Render Markdown and JSON assessment reports."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from html import escape
from typing import Any

from dokimos.evidence.store import EnvironmentManifest
from dokimos.mastg import matrix
from dokimos.report.model import CheckOutcome

_ICON = {"ok": "OK", "skipped": "SKIPPED", "errored": "ERRORED"}


def _scope_md(scope: Mapping[str, Any]) -> list[str]:
    def literal(value: str) -> str:
        return escape(" ".join(value.splitlines()))

    lines = ["## Assessment scope", "", "- Mach-O binaries"]
    lines += [
        f"  - <code>{literal(binary['path'])}</code> ({literal(binary['kind'])})"
        for binary in scope.get("binaries", ())
    ] or ["  - none"]
    lines += ["- Info.plists"]
    lines += [f"  - <code>{literal(path)}</code>" for path in scope.get("info_plists", ())] or [
        "  - none"
    ]
    lines += ["- Skipped artifacts"]
    lines += [
        f"  - <code>{literal(artifact['path'])}</code> ({literal(artifact['reason'])})"
        for artifact in scope.get("skipped_artifacts", ())
    ] or ["  - none"]
    source = scope.get("source", {})
    if source.get("requested"):
        files_scanned = source.get("files_scanned")
        scanned = (
            f"{files_scanned} files scanned" if files_scanned is not None else "scan unavailable"
        )
        lines.append(
            f"- Source: {scanned}, {source.get('oversize_skipped', 0)} oversized, "
            f"{source.get('unreadable_skipped', 0)} unreadable files, "
            f"{source.get('unreadable_dirs_skipped', 0)} unreadable directories"
        )
    else:
        lines.append("- Source: not requested")
    if scope.get("incomplete_reasons"):
        lines += ["- Incomplete run", *(f"  - {literal(r)}" for r in scope["incomplete_reasons"])]
    return lines


def render_report_md(
    outcomes: Sequence[CheckOutcome],
    manifest: EnvironmentManifest,
    app_label: str,
    *,
    scope: Mapping[str, Any] | None = None,
) -> str:
    findings = [f for o in outcomes for f in o.findings]
    confirmed = sum(1 for f in findings if f.status == "confirmed")
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    ran = ", ".join(o.check for o in outcomes if o.status == "ok") or "none"
    lines = [
        f"# Security Assessment — {app_label}",
        "",
        f"Run: {manifest.created} · dokimos {manifest.dokimos_version}",
        "",
        "## Environment",
        "",
        "```json",
        manifest.to_json(),
        "```",
        "",
        "## Summary",
        "",
        f"- checks: {len(outcomes)}"
        f" (ok {sum(1 for o in outcomes if o.status == 'ok')},"
        f" skipped {sum(1 for o in outcomes if o.status == 'skipped')},"
        f" errored {sum(1 for o in outcomes if o.status == 'errored')})",
        f"- checks that ran: {ran}",
        f"- findings: {len(findings)}"
        f" (confirmed: {confirmed}, needs-manual-review: {len(findings) - confirmed})",
        "- by severity: " + (", ".join(f"{k}: {v}" for k, v in sorted(by_sev.items())) or "none"),
        "",
    ]
    if scope is not None:
        lines += [*_scope_md(scope), ""]
    lines += ["## Findings", ""]
    for outcome in outcomes:
        for f in outcome.findings:
            refs = ", ".join(f.masvs_refs + f.mastg_refs) or "n/a"
            block = [
                f"### [{f.severity.upper()}] {f.title} — {f.id} ({f.status})",
                "",
                f"- check: `{outcome.check}` ({refs})",
                f"- evidence: {', '.join(str(p) for p in f.evidence) or 'n/a'}",
                f"- notes: {f.notes}",
            ]
            if f.preview:
                block.append(f"- preview: `{f.preview}`")
            block.append("")
            lines += block
    catalog, rows = matrix.coverage_from_registry()
    execution = matrix.run_execution(rows, outcomes)
    lines += [
        "## MASTG coverage",
        "",
        matrix.render_coverage_md(rows, catalog, execution=execution),
        "",
    ]
    skipped = [o for o in outcomes if o.status != "ok"]
    lines += ["## Skipped / errored checks", ""]
    if skipped:
        lines += [f"- `{o.check}` [{_ICON[o.status]}] {o.reason or ''}" for o in skipped]
    else:
        lines += ["- none"]
    lines += ["", "## Known limitations", ""]
    lines += [f"- {lim}" for lim in manifest.known_limitations]
    return "\n".join(lines)


def render_findings_json(
    outcomes: Sequence[CheckOutcome],
    manifest: EnvironmentManifest,
    *,
    scope: Mapping[str, Any] | None = None,
) -> str:
    def _outcome(o: CheckOutcome) -> dict:
        return {
            "check": o.check,
            "description": o.description,
            "masvs_refs": list(o.masvs_refs),
            "mastg_refs": list(o.mastg_refs),
            "status": o.status,
            "reason": o.reason,
            "findings": [
                {
                    **asdict(f),
                    "masvs_refs": list(f.masvs_refs),
                    "mastg_refs": list(f.mastg_refs),
                    "evidence": [str(p) for p in f.evidence],
                }
                for f in o.findings
            ],
        }

    catalog, rows = matrix.coverage_from_registry()
    execution = matrix.run_execution(rows, outcomes)
    payload = {
        "manifest": json.loads(manifest.to_json()),
        "checks": [_outcome(o) for o in outcomes],
        "coverage": {
            "source_commit": catalog.source_commit,
            "test_count": catalog.test_count,
            "tests": [
                {
                    "id": row.test.id,
                    "title": row.test.title,
                    "category": row.test.category,
                    "url": row.test.url,
                    "status": row.status,
                    "covered_by": list(row.covered_by),
                    "note": row.note,
                    "execution": [asdict(entry) for entry in execution[row.test.id]],
                }
                for row in rows
            ],
        },
    }
    if scope is not None:
        payload["scope"] = dict(scope)
    return json.dumps(payload, indent=2)
