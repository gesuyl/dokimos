"""Find candidate hardcoded secrets in the app's binaries and text assets.

Two tiers:
- **pattern** — a high-confidence credential shape (AWS/GCP/Slack/GitHub/Stripe
  keys, JWTs, bearer tokens, PEM private keys). Each becomes its own finding.
- **entropy** — keyword-adjacent high-entropy runs. These collapse into ONE
  aggregated finding so a noisy React Native / Hermes bundle does not bury the
  real hits; the full list stays in the evidence artifact.

Only the Mach-O binary and bundled Mach-O components used to be scanned, so a
secret living in ``main.jsbundle`` (or other text assets) was invisible. The
text-ish members of the primary bundle are now scanned too.
"""

from __future__ import annotations

import json
import math
import re
import zipfile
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

# Text/asset bundle members worth scanning (the JS/Hermes bundle is the one the
# binary scan cannot see). Suffix-matched; size-capped to keep runs bounded.
_ASSET_SUFFIXES = frozenset(
    {
        ".js",
        ".jsbundle",
        ".hbc",
        ".json",
        ".plist",
        ".strings",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".txt",
        ".map",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".conf",
        ".cfg",
        ".env",
        ".pem",
        ".key",
        ".crt",
        ".cer",
        ".mobileconfig",
        ".manifest",
    }
)
_ASSET_MAX_BYTES = 16 * 1024 * 1024

# High-confidence credential shapes — matched against a candidate run.
_HIGH_CONFIDENCE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("gcp-api-key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("gcp-oauth-token", re.compile(r"ya29\.[0-9A-Za-z_\-]{10,}")),
    ("slack-token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("github-token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("stripe-secret-key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("twilio-key", re.compile(r"SK[0-9a-fA-F]{32}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}")),
    ("pem-private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
# Shapes that need surrounding context; the match must contain the run.
_CONTEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bearer-token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}")),
)
_HIGH_CONFIDENCE_LIMIT = 50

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
    "tier",
    "pattern",
)


def entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def scan_secrets(binary: bytes, seen: set[str] | None = None) -> list[dict]:
    """Find keyword-adjacent high-entropy strings and return redacted findings."""
    return _scan_strings(binary, extract_strings(binary), seen=seen)


def _classify(run: str, string: str) -> str | None:
    for name, pattern in _HIGH_CONFIDENCE:
        if pattern.search(run):
            return name
    for name, pattern in _CONTEXT_PATTERNS:
        for match in pattern.finditer(string):
            if run in match.group():
                return name
    return None


def _scan_strings(
    binary: bytes,
    strings: Iterable[tuple[int, str]],
    *,
    seen: set[str] | None = None,
    archive_path: str | None = None,
) -> list[dict]:
    seen = set() if seen is None else seen
    hits: list[dict] = []
    for offset, string in strings:
        # Translating a character index inside `string` back to a byte offset
        # needs the char width (ASCII 1, UTF-16LE 2) — recovered from the bytes.
        byte_at = binary[offset + 1] if offset + 1 < len(binary) else 1
        char_width = 2 if byte_at == 0 else 1
        keyword_match = _KEYWORD.search(string)
        keyword = keyword_match.group().lower() if keyword_match else ""
        for run_match in _RUN.finditer(string):
            run = run_match.group()
            if run in seen:
                continue
            pattern_name = _classify(run, string)
            # Entropy tier (no pattern match): keyword-adjacent and high-entropy only.
            if pattern_name is None and (not keyword or entropy(run) < MIN_ENTROPY):
                continue
            ent = entropy(run)
            seen.add(run)
            hit = {
                "offset": offset + run_match.start() * char_width,
                "string": string,
                "run": run,
                "run_length": len(run),
                "keyword": keyword or "pattern",
                "entropy": round(ent, 3),
                "fingerprint": fingerprint(run),
                "masked": redact(run, [run]),
                "tier": "pattern" if pattern_name else "entropy",
                "pattern": pattern_name or "",
            }
            if archive_path is not None:
                hit["archive_path"] = archive_path
            hits.append(hit)
    return hits


def _scan_assets(ctx: CheckContext, seen: set[str]) -> list[dict]:
    """Scan text-ish members of the primary bundle straight from the IPA zip."""
    if not ctx.archive_app_path:
        return []
    try:
        archive = zipfile.ZipFile(ctx.ipa_path)
    except (OSError, zipfile.BadZipFile):
        return []
    prefix = ctx.archive_app_path.rstrip("/") + "/"
    hits: list[dict] = []
    with archive:
        for info in archive.infolist():
            if info.is_dir() or not info.filename.startswith(prefix):
                continue
            if Path(info.filename).suffix.lower() not in _ASSET_SUFFIXES:
                continue
            if info.file_size > _ASSET_MAX_BYTES:
                continue
            try:
                data = archive.read(info)
            except (zipfile.BadZipFile, RuntimeError, EOFError):
                continue
            hits.extend(
                _scan_strings(data, extract_strings(data), seen=seen, archive_path=info.filename)
            )
    return hits


def _source(hit: dict) -> str:
    return f"Archive member {hit['archive_path']}" if hit.get("archive_path") else "the main binary"


def _run(ctx: CheckContext) -> list[Finding]:
    seen: set[str] = set()
    hits = _scan_strings(ctx.binary_data, ctx.binary_strings, seen=seen)
    for component in ctx.bundle_components:
        try:
            data = component.binary_path.read_bytes()
        except OSError:
            continue
        hits.extend(
            _scan_strings(
                data,
                extract_strings(data),
                seen=seen,
                archive_path=component.archive_path,
            )
        )
    hits.extend(_scan_assets(ctx, seen))
    if not hits:
        return []

    rows = [{key: hit[key] for key in _EVIDENCE_KEYS if key in hit} for hit in hits]
    ctx.run.artifact("secrets/hits.json").write_text(json.dumps(rows, indent=2))

    pattern_hits = [h for h in hits if h["tier"] == "pattern"]
    entropy_hits = [h for h in hits if h["tier"] != "pattern"]
    findings: list[Finding] = []
    for hit in pattern_hits[:_HIGH_CONFIDENCE_LIMIT]:
        findings.append(
            Finding(
                id=f"secrets-{len(findings) + 1}",
                check=_NAME,
                title=f"Hardcoded secret ({hit['pattern']}) in {_source(hit)}",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{_source(hit)} matches {hit['pattern']}; offset {hit['offset']:#x}, "
                    f"fingerprint {hit['fingerprint']} — triage impact manually"
                ),
                preview=hit["masked"],
                mastg_refs=("MASTG-TEST-0213",),
            )
        )
    suppressed = len(pattern_hits) - _HIGH_CONFIDENCE_LIMIT
    if suppressed > 0:
        findings.append(
            Finding(
                id=f"secrets-{len(findings) + 1}",
                check=_NAME,
                title=f"{suppressed} further high-confidence secret candidate(s) suppressed",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{len(pattern_hits)} high-confidence matches total; the first "
                    f"{_HIGH_CONFIDENCE_LIMIT} are reported individually and the rest are in "
                    "the evidence artifact"
                ),
                preview=f"{suppressed} suppressed",
                mastg_refs=("MASTG-TEST-0213",),
            )
        )
    if entropy_hits:
        by_source: Counter[str] = Counter(_source(h) for h in entropy_hits)
        top = ", ".join(h["fingerprint"] for h in entropy_hits[:10])
        findings.append(
            Finding(
                id="secrets-entropy",
                check=_NAME,
                title=f"{len(entropy_hits)} high-entropy secret candidate(s) (entropy tier)",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{len(entropy_hits)} keyword-adjacent high-entropy runs found; sources: "
                    f"{', '.join(f'{k} ({v})' for k, v in by_source.most_common())}; "
                    f"fingerprints (first 10): {top} — triage the full list in the evidence "
                    "artifact"
                ),
                preview=f"{len(entropy_hits)} entropy candidates",
                mastg_refs=("MASTG-TEST-0213",),
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="keyword-adjacent high-entropy string scan of bundled binaries and text assets",
    masvs_refs=("MASVS-CRYPTO-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0213",),
)
