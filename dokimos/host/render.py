"""Renderers for PreflightReport: terminal text and JSON."""

from __future__ import annotations

import json

from dokimos.host.preflight import PreflightReport

_ICONS = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "unknown": "UNKNOWN"}


def render_text(report: PreflightReport) -> str:
    lines = ["Host preflight", "=============="]
    for r in report.results:
        lines.append(f"[{_ICONS[r.status]:<7}] {r.name}: {r.detail}")
        if r.status in {"fail", "warn", "unknown"} and r.remediation:
            lines.append(f"           fix: {r.remediation}")
    lines.append("")
    lines.append(f"Verdict: {report.verdict.upper()}")
    if report.verdict == "blocked":
        lines.append(
            "The host cannot run vphone-cli until every FAIL above is resolved "
            "(each carries its `fix:` remediation)."
        )
    return "\n".join(lines)


def render_json(report: PreflightReport) -> str:
    return json.dumps(
        {
            "verdict": report.verdict,
            "results": [
                {
                    "name": r.name,
                    "status": r.status,
                    "detail": r.detail,
                    "remediation": r.remediation,
                }
                for r in report.results
            ],
        },
        indent=2,
    )
