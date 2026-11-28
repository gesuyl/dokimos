"""Render Markdown and JSON assessment reports."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict

from dokimos.evidence.store import EnvironmentManifest
from dokimos.mastg import matrix
from dokimos.report.model import CheckOutcome

_ICON = {"ok": "OK", "skipped": "SKIPPED", "errored": "ERRORED"}


def render_report_md(
    outcomes: Sequence[CheckOutcome], manifest: EnvironmentManifest, app_label: str
) -> str:
    findings = [f for o in outcomes for f in o.findings]
    confirmed = sum(1 for f in findings if f.status == "confirmed")
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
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
        f"- findings: {len(findings)}"
        f" (confirmed: {confirmed}, needs-manual-review: {len(findings) - confirmed})",
        "- by severity: " + (", ".join(f"{k}: {v}" for k, v in sorted(by_sev.items())) or "none"),
        "",
        "## Findings",
        "",
    ]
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
    # Propagate coverage integrity failures to the assessment.
    lines += ["## MASTG coverage", "", matrix.coverage_md_from_registry(), ""]
    skipped = [o for o in outcomes if o.status != "ok"]
    lines += ["## Skipped / errored checks", ""]
    if skipped:
        lines += [f"- `{o.check}` [{_ICON[o.status]}] {o.reason or ''}" for o in skipped]
    else:
        lines += ["- none"]
    lines += ["", "## Known limitations", ""]
    lines += [f"- {lim}" for lim in manifest.known_limitations]
    return "\n".join(lines)


def render_findings_json(outcomes: Sequence[CheckOutcome], manifest: EnvironmentManifest) -> str:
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

    return json.dumps(
        {"manifest": json.loads(manifest.to_json()), "checks": [_outcome(o) for o in outcomes]},
        indent=2,
    )
