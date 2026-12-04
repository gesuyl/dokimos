"""Find candidate hardcoded secrets in the app's binaries."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint, redact
from dokimos.intake.strings import extract_strings
from dokimos.report.model import Finding

_KEYWORD = re.compile(r"(api|key|token|secret|password|passwd|credential)", re.IGNORECASE)
_RUN = re.compile(r"[A-Za-z0-9_\-]{12,}")

MIN_ENTROPY = 3.2

# Raw `string`/`run` values are triage-only and must never reach evidence.
_NAME = "hardcoded-secrets"
_EVIDENCE_REL = "evidence/secrets/hits.json"
_EVIDENCE_KEYS = (
    "offset",
    "run_length",
    "keyword",
    "entropy",
    "fingerprint",
    "masked",
    "archive_path",
)


def entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def scan_secrets(binary: bytes) -> list[dict]:
    """Find keyword-adjacent high-entropy strings and return redacted findings."""
    return _scan_strings(binary, extract_strings(binary))


def _scan_strings(binary: bytes, strings: Iterable[tuple[int, str]]) -> list[dict]:
    hits: list[dict] = []
    seen: set[str] = set()
    for offset, string in strings:
        # Translating a character index inside `string` back to a byte
        # offset requires the char width (ASCII 1, UTF-16LE 2); the shared
        # extractor drops it, so recover it from the bytes — UTF-16LE runs
        # carry a NUL at every odd offset, ASCII runs none (runs are >= 8
        # chars, so offset+1 is always inside the match).
        char_width = 2 if binary[offset + 1] == 0 else 1
        keyword_match = _KEYWORD.search(string)
        if keyword_match is None:
            continue
        keyword = keyword_match.group().lower()
        for run_match in _RUN.finditer(string):
            run = run_match.group()
            if run in seen:
                continue
            ent = entropy(run)
            if ent < MIN_ENTROPY:
                continue
            seen.add(run)
            hits.append(
                {
                    "offset": offset + run_match.start() * char_width,
                    "string": string,
                    "run": run,
                    "run_length": len(run),
                    "keyword": keyword,
                    "entropy": round(ent, 3),
                    "fingerprint": fingerprint(run),
                    "masked": redact(run, [run]),
                }
            )
    return hits


def _run(ctx: CheckContext) -> list[Finding]:
    hits = _scan_strings(ctx.binary_data, ctx.binary_strings)
    for component in ctx.bundle_components:
        hits.extend(
            {**hit, "archive_path": component.archive_path}
            for hit in scan_secrets(component.binary_path.read_bytes())
        )
    if not hits:
        return []
    rows = [{key: hit[key] for key in _EVIDENCE_KEYS if key in hit} for hit in hits]
    evidence_path = ctx.run.artifact("secrets/hits.json")
    evidence_path.write_text(json.dumps(rows, indent=2))
    findings: list[Finding] = []
    for i, hit in enumerate(hits, start=1):
        archive_path = hit.get("archive_path")
        source = f"Archive member {archive_path}. " if archive_path is not None else ""
        findings.append(
            Finding(
                id=f"secrets-{i}",
                check=_NAME,
                title=f"Hardcoded secret candidate ({hit['keyword']}, entropy {hit['entropy']})",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{source}binary offset {hit['offset']:#x}, run length {hit['run_length']}, "
                    f"fingerprint {hit['fingerprint']} — triage impact manually"
                ),
                preview=hit["masked"],
                mastg_refs=("MASTG-TEST-0213",),
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="keyword-adjacent high-entropy string scan of bundled binaries",
    masvs_refs=("MASVS-CRYPTO-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0213",),
)
