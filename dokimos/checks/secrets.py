"""Find candidate hardcoded secrets in the app's binaries and text assets.

Three tiers:
- **pattern** — a high-confidence credential shape (AWS/GCP/Slack/GitHub/Stripe
  keys, JWTs, bearer tokens, PEM private keys). Each becomes its own finding.
- **entropy** — keyword-adjacent high-entropy runs. These collapse into ONE
  aggregated finding so a noisy React Native / Hermes bundle does not bury the
  real hits; the full list stays in the evidence artifact.
- **credential** — a hardcoded username/password literal (``admin123``,
  ``password=Winter2023``) in the app's own binary. Short keyword-free literals
  slip past both other tiers; each becomes its own finding.

Only the Mach-O binary and bundled Mach-O components used to be scanned, so a
secret living in ``main.jsbundle`` (or other text assets) was invisible. The
text-ish members of the primary bundle are now scanned too.

The entropy tier is scoped to app-owned code: the main binary, app extensions
and text assets. Bundled third-party SDKs and the Swift runtime
(``Frameworks/*``, ``libswift*.dylib``) are skipped there — their strings are
vendor noise that buries the app's real hits (a stock Swift app produced 3400+
such candidates from ``libswiftFoundation``/``libswiftCore`` alone). The
high-confidence pattern tier still scans every component.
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
from dokimos.intake.classify import is_vendor_component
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

# Credential-literal tier: a hardcoded username/password (DVIA ships
# ``admin123``). These are short and keyword-free, so the entropy gate (keyword
# + >=3.2 bits) and the shape patterns both miss them.
_CRED_CONTEXT = re.compile(
    r"(user|login|admin|pass|passwd|pwd|secret|credential|apikey|token)", re.IGNORECASE
)
# A word-shaped literal ending in a digit run: ``admin123``, ``Passw0rd2023``.
# The trailing digits matter — without them ``base64Credentials`` and Swift
# mangled symbols (``q7showTouchIDBypassyyF``) pollute the results.
_CRED_SHAPE = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*[A-Za-z_\-][0-9]{2,}")
_CRED_PAIR = re.compile(
    r"(?:user|login|admin|pass|passwd|pwd|secret|credential|apikey|token)"
    r"\s*[=:]\s*([A-Za-z0-9_\-]{5,24})",
    re.IGNORECASE,
)
_CREDENTIAL_LIMIT = 20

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
    allow_entropy: bool = True,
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
            ent = entropy(run)
            # Entropy tier (no pattern match): keyword-adjacent and high-entropy
            # only, and never in a vendored component (pure noise there).
            if pattern_name is None and (not allow_entropy or not keyword or ent < MIN_ENTROPY):
                continue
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


def _credential_shape(text: str) -> bool:
    """A word-shaped literal ending in a digit run, 6-24 chars (``admin123``)."""
    return 6 <= len(text) <= 24 and text.isascii() and bool(_CRED_SHAPE.fullmatch(text))


def _scan_credential_literals(strings: Iterable[tuple[int, str]]) -> list[dict]:
    """Find standalone / ``key=value`` credential literals in an app binary."""
    hits: list[dict] = []
    seen: set[str] = set()
    for offset, string in strings:
        candidates: list[str] = []
        stripped = string.strip()
        # A bare literal only counts when the word itself names a credential;
        # a ``key=value`` pair carries its context in the key.
        if _credential_shape(stripped) and _CRED_CONTEXT.search(stripped):
            candidates.append(stripped)
        for match in _CRED_PAIR.finditer(string):
            value = match.group(1)
            if _credential_shape(value):
                candidates.append(value)
        for run in candidates:
            if run in seen:
                continue
            seen.add(run)
            keyword = _CRED_CONTEXT.search(run) or _CRED_CONTEXT.search(string)
            hits.append(
                {
                    "offset": offset,
                    "string": string,
                    "run": run,
                    "run_length": len(run),
                    "keyword": keyword.group().lower() if keyword else "credential",
                    "entropy": round(entropy(run), 3),
                    "fingerprint": fingerprint(run),
                    "masked": redact(run, [run]),
                    "tier": "credential",
                    "pattern": "",
                }
            )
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
        # Pattern tier still scans every component; the noisy entropy tier is
        # skipped for vendored SDKs and the Swift runtime.
        hits.extend(
            _scan_strings(
                data,
                extract_strings(data),
                seen=seen,
                archive_path=component.archive_path,
                allow_entropy=not is_vendor_component(component.archive_path),
            )
        )
    hits.extend(_scan_assets(ctx, seen))
    credential_hits = _scan_credential_literals(ctx.binary_strings)
    hits.extend(credential_hits)
    if not hits:
        return []

    rows = [{key: hit[key] for key in _EVIDENCE_KEYS if key in hit} for hit in hits]
    ctx.run.artifact("secrets/hits.json").write_text(json.dumps(rows, indent=2))

    pattern_hits = [h for h in hits if h["tier"] == "pattern"]
    entropy_hits = [h for h in hits if h["tier"] == "entropy"]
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
    ordered_credentials = sorted(credential_hits, key=lambda h: (h["run_length"], h["run"]))
    for hit in ordered_credentials[:_CREDENTIAL_LIMIT]:
        findings.append(
            Finding(
                id=f"secrets-credential-{len(findings) + 1}",
                check=_NAME,
                title=f"Hardcoded credential literal in {_source(hit)}",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"A short credential literal ({hit['keyword']}-shaped, length "
                    f"{hit['run_length']}) sits in {_source(hit)} at offset "
                    f"{hit['offset']:#x}, fingerprint {hit['fingerprint']} — confirm it is "
                    "not a shipped default username/password"
                ),
                preview=hit["masked"],
                mastg_refs=("MASTG-TEST-0213",),
            )
        )
    suppressed_creds = len(ordered_credentials) - _CREDENTIAL_LIMIT
    if suppressed_creds > 0:
        findings.append(
            Finding(
                id=f"secrets-credential-{len(findings) + 1}",
                check=_NAME,
                title=f"{suppressed_creds} further credential literal(s) suppressed",
                masvs_refs=("MASVS-CRYPTO-1",),
                severity="high",
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{len(ordered_credentials)} credential literals total; the rest are in "
                    "the evidence artifact"
                ),
                preview=f"{suppressed_creds} suppressed",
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
