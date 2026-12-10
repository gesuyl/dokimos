"""Inspect PIE flags and stack-canary and ARC symbol markers."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.classify import is_apple_runtime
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


def _findings(hardening: dict, evidence: Path, binary_label: str) -> list[Finding]:
    return [
        Finding(
            id=f"hardening-{key}",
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

    # Bundled components: skip Apple's runtime dylibs (a stock Swift app would
    # otherwise raise a "marker absent" finding for every libswift*.dylib) and
    # roll the rest into one finding per marker instead of one per component.
    components = [c for c in ctx.bundle_components if not is_apple_runtime(c.archive_path)]
    if components:
        rows = []
        for component in components:
            parsed = parse_hardening(component.binary_path.read_bytes())
            rows.append(
                {
                    "archive_path": component.archive_path,
                    "stack_canary": parsed["stack_canary"],
                    "arc": parsed["arc"],
                }
            )
        components_evidence = ctx.run.artifact("hardening/components.json")
        components_evidence.write_text(json.dumps(rows, indent=2))
        relative = components_evidence.relative_to(ctx.run.root)
        for key in ("stack_canary", "arc"):
            missing = [row["archive_path"] for row in rows if row[key] is False]
            if not missing:
                continue
            listed = ", ".join(missing[:6]) + (" …" if len(missing) > 6 else "")
            findings.append(
                Finding(
                    id=f"hardening-{key}-components",
                    check=_NAME,
                    title=f"{_TITLES[key]} in {len(missing)} bundled component(s)",
                    masvs_refs=("MASVS-RESILIENCE-1",),
                    severity="info",
                    status="needs-manual-review",
                    evidence=(relative,),
                    notes=f"Scanned {listed}. {_HARDENING_NOTES[key]}",
                    preview="",
                    mastg_refs=(_MASTG[key],),
                )
            )
    return findings


CHECK = Check(
    name=_NAME,
    description="App PIE flags and stack-canary and ARC markers in bundled binaries",
    masvs_refs=("MASVS-RESILIENCE-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0228", "MASTG-TEST-0229", "MASTG-TEST-0230"),
)
