"""Redaction gate: anything leaving the evidence store passes through here."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

_GENERIC_PATTERNS = (
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{8,}"),
)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def redact(text: str, secrets: Sequence[str] = ()) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, f"<redacted:{fingerprint(secret)}>")
    for pattern in _GENERIC_PATTERNS:
        text = pattern.sub(lambda m: f"<redacted:{fingerprint(m.group(0))}>", text)
    return text


# A secret keyword anywhere on a line makes that line's quoted literals
# suspect — family-aware redaction for NON-source-secrets hit rows (the
# source-secrets family redacts the extracted exact value instead). The
# keyword prefix-match (\w*token\w* etc.) must stay broad enough to catch
# api_key / apiKey / X-Api-Key; false positives (e.g. "monkey") only cost a
# fingerprint tag on an already-suspect line.
_SECRET_KEYWORD = re.compile(r"(?i)\b\w*(?:token|key|secret|password|bearer)s?\b")
_QUOTED_RUN = re.compile(r"""["']([A-Za-z0-9+/_\-=]{12,})["']""")


def redact_cross_family(text: str) -> str:
    """redact() plus keyword-adjacent quoted-literal redaction, per line."""
    text = redact(text)
    kept: list[str] = []
    for line in text.splitlines(keepends=True):
        if _SECRET_KEYWORD.search(line):
            line = _QUOTED_RUN.sub(
                lambda m: f"<redacted:{fingerprint(m.group(1))}>", line.rstrip("\n")
            ) + ("\n" if line.endswith("\n") else "")
        kept.append(line)
    return "".join(kept)
