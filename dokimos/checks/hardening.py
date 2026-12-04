"""Inspect PIE flags and stack-canary and ARC symbol markers."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.macho import parse_hardening
from dokimos.report.model import Finding

_NAME = "binary-hardening"
_TITLES = {
    "pie": "PIE (position-independent executable) flag absent",
    "stack_canary": "Stack-canary symbol marker absent",
    "arc": "Automatic Reference Counting symbol marker absent",
}
_HARDENING_NOTES = {
    "pie": "PIE flag absent from at least one arm64 header.",
    "stack_canary": "A symbol marker gives a partial view of stack-canary coverage.",
    "arc": "A symbol marker gives a partial view of ARC coverage.",
}

_MASTG = {
    "pie": "MASTG-TEST-0228",
    "stack_canary": "MASTG-TEST-0229",
    "arc": "MASTG-TEST-0230",
}


def _findings(
    hardening: dict, evidence: Path, binary_label: str, suffix: str = ""
) -> list[Finding]:
    return [
        Finding(
            id=f"hardening-{key}{suffix}",
            check=_NAME,
            title=_TITLES[key],
            masvs_refs=("MASVS-RESILIENCE-1",),
            severity="info",
            status="needs-manual-review",
            evidence=(evidence,),
            notes=f"Scanned {binary_label}. {_HARDENING_NOTES[key]}",
            preview="",
            mastg_refs=(_MASTG[key],),
        )
        for key in _MASTG
        if hardening.get(key) is False
    ]


def _run(ctx: CheckContext) -> list[Finding]:
    hardening = parse_hardening(ctx.binary_data)
    evidence = ctx.run.artifact("hardening/summary.json")
    evidence.write_text(json.dumps(hardening, indent=2))
    findings = _findings(hardening, evidence.relative_to(ctx.run.root), "the app binary")
    if ctx.bundle_components:
        rows = []
        components_evidence = ctx.run.artifact("hardening/components.json")
        for index, component in enumerate(ctx.bundle_components, start=1):
            hardening = parse_hardening(component.binary_path.read_bytes())
            markers = {"stack_canary": hardening["stack_canary"], "arc": hardening["arc"]}
            rows.append({"archive_path": component.archive_path, **markers})
            findings.extend(
                _findings(
                    markers,
                    components_evidence.relative_to(ctx.run.root),
                    component.archive_path,
                    f"-component-{index}",
                )
            )
        components_evidence.write_text(json.dumps(rows, indent=2))
    return findings


CHECK = Check(
    name=_NAME,
    description="App PIE flags and stack-canary and ARC markers in bundled binaries",
    masvs_refs=("MASVS-RESILIENCE-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0228", "MASTG-TEST-0229", "MASTG-TEST-0230"),
)
