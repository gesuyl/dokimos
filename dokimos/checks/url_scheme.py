"""Fuzz the app's exported URL schemes with malformed deep links."""

from __future__ import annotations

import json
import plistlib
from contextlib import suppress
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_GUEST, CheckContext
from dokimos.checks.registry import Check
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.report.model import Finding

_NAME = "url-scheme-fuzz"
_EVIDENCE = "evidence/interfaces/url-scheme-fuzz.json"

# Malformed deep links: empty authority, encoded NUL, path traversal, IP literal,
# an oversized argument. A crash or a dropped handler leaves the app not frontmost.
_MALFORMED = (
    "{s}://",
    "{s}://%00",
    "{s}://../../../../etc/passwd",
    "{s}://[::1]/",
    "{s}://{pad}",
)
_PAD = "A" * 1500


def schemes(plist_path: Path) -> list[str]:
    """The app's exported CFBundleURLSchemes (sorted, unique)."""
    try:
        plist = plistlib.loads(plist_path.read_bytes())
    except (OSError, ValueError):
        return []
    found: list[str] = []
    for url_type in plist.get("CFBundleURLTypes") or []:
        if isinstance(url_type, dict):
            for scheme in url_type.get("CFBundleURLSchemes") or []:
                if isinstance(scheme, str) and scheme:
                    found.append(scheme)
    return sorted(set(found))


def _app_alive(session: Any, binary_name: str) -> bool:
    """Whether the app's process is still in the table (a crash = gone)."""
    try:
        listing = session.call("processes.list", {"filter": binary_name, "limit": 20})
    except Vphone2Error:
        return True  # unknown: never turn a failed probe into a crash claim
    return any(str(p.get("name")) == binary_name for p in listing.get("processes", []))


def _run(ctx: CheckContext) -> list[Finding]:
    session = ctx.guest
    if session is None:
        raise RuntimeError("url-scheme-fuzz: no vphone 2.x guest in context")
    exported = schemes(ctx.plist_path)
    if not exported:
        return []
    binary_name = ctx.binary_path.name
    with suppress(Vphone2Error):
        session.launch(ctx.bundle_id)  # ensure it is running so "alive" is meaningful
    results: list[dict[str, Any]] = []
    crashed: list[dict[str, Any]] = []
    for scheme in exported:
        for template in _MALFORMED:
            url = template.format(s=scheme, pad=_PAD)
            entry: dict[str, Any] = {"scheme": scheme, "url": url}
            try:
                session.call("apps.open_url", {"url": url})
            except Vphone2Error as exc:
                entry["error"] = str(exc)
            alive = _app_alive(session, binary_name)
            entry["alive"] = alive
            if not alive:
                entry["crashed"] = True
                crashed.append(entry)
            results.append(entry)
    ctx.run.artifact("interfaces/url-scheme-fuzz.json").write_text(json.dumps(results, indent=2))
    if not crashed:
        return []
    return [
        Finding(
            id="url-scheme-1",
            check=_NAME,
            title=f"Malformed deep link killed the app ({len(crashed)} input(s))",
            masvs_refs=("MASVS-PLATFORM",),
            severity="high",
            status="needs-manual-review",
            evidence=(Path(_EVIDENCE),),
            notes=(
                f"{len(crashed)} malformed URL-scheme input(s) to {', '.join(exported)} "
                "left the app's process gone (crash), suggesting missing input validation "
                "in a URL-scheme handler. Review evidence/interfaces/url-scheme-fuzz.json."
            ),
            preview=", ".join(sorted({str(r["scheme"]) for r in crashed})),
            mastg_refs=("MASTG-TEST-0370",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Fuzz exported URL schemes with malformed deep links",
    masvs_refs=("MASVS-PLATFORM",),
    requires=frozenset({CAP_APP, CAP_GUEST}),
    run=_run,
    mastg_refs=("MASTG-TEST-0370",),
)
