"""Flag credential-shaped values the app wrote to the system log at runtime."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_GUEST, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.runner import CheckSkipped
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.evidence.redact import fingerprint, redact
from dokimos.report.model import Finding

_NAME = "sensitive-logging"
_EVIDENCE = "evidence/logs/syslog-hits.json"
_TOKEN = re.compile(r"(?:tok_|sk_|Bearer\s|eyJ|password=)[A-Za-z0-9_.\-]{8,}")
# Server-side substrings that bound each syslog reply to a few lines.
_NEEDLES = ("token", "password", "passwd", "secret", "Bearer", "apikey", "api_key")


def _run(ctx: CheckContext) -> list[Finding]:
    session = ctx.guest
    if session is None:
        raise RuntimeError("sensitive-logging: no vphone 2.x guest in context")
    # Filter server-side: a full syslog reply trips the vsock size cap (the
    # socket drops mid-reply), so one narrow query per needle keeps it tiny.
    # logs.syslog caps seconds at 60.
    messages: dict[str, str] = {}
    seen_any = False
    for needle in _NEEDLES:
        try:
            result = session.call(
                "logs.syslog",
                {
                    "process": ctx.binary_path.name,
                    "message_contains": needle,
                    "seconds": 20,
                    "max_lines": 20,  # a larger reply/window trips the vsock cap
                },
            )
        except Vphone2Error:
            continue
        seen_any = True
        for entry in result.get("entries", []):
            text = entry.get("message") if isinstance(entry, dict) else None
            text = str(text if text is not None else entry)
            messages.setdefault(text, text)
    if not seen_any:
        raise CheckSkipped("syslog unavailable (all filtered queries failed)")

    hits: list[dict[str, Any]] = []
    for text in messages.values():
        for match in _TOKEN.findall(text):
            hits.append({"fingerprint": fingerprint(match), "message": redact(text, [match])[:200]})
    ctx.run.artifact("logs/syslog-hits.json").write_text(json.dumps(hits, indent=2))
    if not hits:
        return []
    fingerprints = sorted({str(hit["fingerprint"]) for hit in hits})
    return [
        Finding(
            id="logging-1",
            check=_NAME,
            title=f"Credential-shaped value in the system log ({len(hits)} hit(s))",
            masvs_refs=("MASVS-STORAGE-1",),
            severity="low",
            status="confirmed",
            evidence=(Path(_EVIDENCE),),
            notes=(
                f"{len(hits)} syslog line(s) matched credential patterns during the run; "
                f"fingerprint(s): {', '.join(fingerprints[:5])}. Runtime logs are readable "
                "by other apps and the device console."
            )
            + (f" {ctx.drive_note}" if ctx.drive_note else ""),
            preview=", ".join(fingerprints[:3]),
            mastg_refs=("MASTG-TEST-0296",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Runtime scan of the guest system log for credential-shaped lines",
    masvs_refs=("MASVS-STORAGE-1",),
    requires=frozenset({CAP_APP, CAP_GUEST}),
    run=_run,
    mastg_refs=("MASTG-TEST-0296",),
)
