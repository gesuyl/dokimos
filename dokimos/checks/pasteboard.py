"""Flag credential-shaped material left on the general pasteboard after a drive."""

from __future__ import annotations

import json
import re
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_GUEST, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint
from dokimos.report.model import Finding

_NAME = "pasteboard-leakage"
_EVIDENCE = "evidence/pasteboard/current.json"
_TOKEN = re.compile(r"(?:tok_|sk_|Bearer\s|eyJ)[A-Za-z0-9_.\-]{12,}")


def _run(ctx: CheckContext) -> list[Finding]:
    session = ctx.guest
    if session is None:
        raise RuntimeError("pasteboard-leakage: no vphone 2.x guest in context")
    clip = session.call("clipboard.get")
    text = str(clip.get("text") or "")
    matches = _TOKEN.findall(text)
    ctx.run.artifact("pasteboard/current.json").write_text(
        json.dumps(
            {
                "has_text": bool(clip.get("has_text")),
                "fingerprints": [fingerprint(m) for m in matches],
            },
            indent=2,
        )
    )
    if not matches:
        return []
    fingerprints = [fingerprint(m) for m in matches]
    return [
        Finding(
            id="pasteboard-1",
            check=_NAME,
            title="Credential-shaped text left on the general pasteboard",
            masvs_refs=("MASVS-STORAGE-1",),
            severity="medium",
            status="needs-manual-review",
            evidence=(Path(_EVIDENCE),),
            notes=(
                "After the drive the general pasteboard held credential-shaped text "
                f"(fingerprint(s): {', '.join(fingerprints)}). Any app can read the "
                "pasteboard; a secret copied there leaks. The pasteboard is a shared "
                "OS resource, so attribute the write to this app's drive before "
                "confirming."
            )
            + (f" {ctx.drive_note}" if ctx.drive_note else ""),
            preview=", ".join(fingerprints),
            mastg_refs=("MASTG-TEST-0277",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Read the general pasteboard after the drive and flag credentials",
    masvs_refs=("MASVS-STORAGE-1",),
    requires=frozenset({CAP_APP, CAP_GUEST}),
    run=_run,
    mastg_refs=("MASTG-TEST-0277",),
)
