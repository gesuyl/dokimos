"""source-scan: curated Swift SAST rules over the --source checkout.
Every finding is needs-manual-review — context-blind regex hits are leads
(api-usage-scan bar). Matched lines are redacted; secret values fingerprint."""

from __future__ import annotations

import json
import re
from pathlib import Path

from dokimos.checks.context import CAP_SOURCE, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.runner import CheckSkipped
from dokimos.checks.secrets import MIN_ENTROPY, entropy
from dokimos.evidence.redact import fingerprint, redact, redact_cross_family
from dokimos.report.model import Finding
from dokimos.sast.engine import scan
from dokimos.sast.source import enumerate_sources
from dokimos.sast.swift_rules import RULES

_NAME = "source-scan"
_EVIDENCE = "evidence/source-scan/hits.json"
_QUOTED = re.compile(r'"([^"\n]{12,})"')


def _run(ctx: CheckContext) -> list[Finding]:
    assert ctx.source_root is not None  # runner gate: CAP_SOURCE implies a root
    inventory = enumerate_sources(ctx.source_root, extra_excludes=ctx.sast_exclude)
    unreadable: list[Path] = []
    hits = scan(ctx.source_root, inventory.files, RULES, unreadable=unreadable)
    files_scanned = len(inventory.files) - len(unreadable)
    rows: list[dict] = []
    for hit in hits:
        rule = next(r for r in RULES if r.id == hit.rule_id)
        row: dict = {
            "family": rule.id,
            "rule_id": hit.rule_id,
            "path": hit.path,
            "line": hit.line,
            "matched_text_redacted": redact_cross_family(hit.matched_text),
        }
        if rule.id == "source-secrets":
            quoted = _QUOTED.search(hit.matched_text)
            if quoted is None or entropy(quoted.group(1)) < MIN_ENTROPY:
                continue  # lead insufficient: no high-entropy literal on the line
            value = quoted.group(1)
            # The extracted value never leaves: redact it out of the matched
            # line (generic patterns alone do not catch arbitrary tokens) and
            # store only its fingerprint beside it.
            row["matched_text_redacted"] = redact(hit.matched_text, (value,))
            row["fingerprint"] = fingerprint(value)
        rows.append(row)
    ctx.run.artifact("source-scan/hits.json").write_text(
        json.dumps(
            {
                "files_scanned": files_scanned,
                "oversize_skipped": inventory.oversize_skipped,
                "unreadable_skipped": inventory.unreadable_skipped + len(unreadable),
                "unreadable_dirs_skipped": inventory.unreadable_dirs_skipped,
                "excludes": list(ctx.sast_exclude),
                "hits": rows,
            },
            indent=2,
        )
    )
    if not files_scanned:
        raise CheckSkipped("No Swift files were readable and in scope.")
    findings: list[Finding] = []
    for rule in RULES:
        family_rows = [r for r in rows if r["family"] == rule.id]
        if not family_rows:
            continue
        refs = "; ".join(f"{r['path']}:{r['line']}" for r in family_rows[:5])
        findings.append(
            Finding(
                id=f"source-{rule.id}-1",
                check=_NAME,
                title=rule.title,
                masvs_refs=rule.masvs_refs,
                mastg_refs=rule.mastg_refs,
                severity=rule.severity,
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE),),
                notes=f"{refs} ({len(family_rows)} hit(s)) — triage manually",
                preview="",
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="curated Swift SAST rules over the --source checkout (file:line leads)",
    masvs_refs=(
        "MASVS-PLATFORM-2",
        "MASVS-NETWORK-1",
        "MASVS-NETWORK-2",
        "MASVS-STORAGE-1",
        "MASVS-STORAGE-2",
        "MASVS-CRYPTO-1",
        "MASVS-CODE-1",
    ),
    mastg_refs=tuple(sorted({ref for rule in RULES for ref in rule.mastg_refs})),
    requires=frozenset({CAP_SOURCE}),
    run=_run,
)
