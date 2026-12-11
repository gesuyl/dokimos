"""Renderers for PreflightReport: terminal text and JSON."""

from __future__ import annotations

import json

from dokimos.host.preflight import PreflightReport
from dokimos.host.style import Styler, use_colour


def render_text(report: PreflightReport, *, colour: bool | None = None) -> str:
    styler = Styler(use_colour() if colour is None else colour)
    labels = [r.name.replace("-", " ") for r in report.results]
    width = max((len(label) for label in labels), default=0)
    lines = [styler.heading("dokimos preflight", "vphone 2.x host posture"), ""]
    for result, label in zip(report.results, labels, strict=True):
        lines.append(styler.row(result.status, label, result.detail, width=width))
        if result.status in {"fail", "warn", "unknown"} and result.remediation:
            lines.append(styler.fix(result.remediation))
    lines.append("")
    lines.append(styler.verdict_line(report.verdict))
    if report.verdict == "blocked":
        lines.append(styler.dim("  resolve every FAIL above — each carries its fix"))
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
