"""S2 binary-hardening: PIE / stack canary / ARC presence (MASTG basics)."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.macho import parse_hardening
from dokimos.report.model import Finding

_NAME = "binary-hardening"
_EVIDENCE_REL = "evidence/hardening/summary.json"

_LABELS = {
    "pie": "PIE (position-independent executable)",
    "stack_canary": "stack canaries",
    "arc": "Automatic Reference Counting",
}

_MASTG = {
    "pie": "MASTG-TEST-0228",
    "stack_canary": "MASTG-TEST-0229",
    "arc": "MASTG-TEST-0230",
}


def _run(ctx: CheckContext) -> list[Finding]:
    hardening = parse_hardening(ctx.binary_path.read_bytes())
    ctx.run.artifact("hardening/summary.json").write_text(json.dumps(hardening, indent=2))
    return [
        Finding(
            id=f"hardening-{key}",
            check=_NAME,
            title=f"Binary mitigation missing: {_LABELS[key]}",
            masvs_refs=("MASVS-RESILIENCE-1",),
            severity="info",
            status="needs-manual-review",
            evidence=(Path(_EVIDENCE_REL),),
            notes=f"parse_hardening: {key}=False (see evidence summary)",
            preview="",
            mastg_refs=(_MASTG[key],),
        )
        for key in ("pie", "stack_canary", "arc")
        if not hardening[key]
    ]


CHECK = Check(
    name=_NAME,
    description="PIE / stack-canary / ARC presence in the app binary",
    masvs_refs=("MASVS-RESILIENCE-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0228", "MASTG-TEST-0229", "MASTG-TEST-0230"),
)
