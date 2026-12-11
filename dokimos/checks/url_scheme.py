"""Fuzz the app's exported URL schemes with malformed deep links.

**Delivery is opt-in** (``url_scheme_fuzz = true``). On the vphone 2.x guest the
only way to hand a URL to the app is :meth:`VphoneSession` ``apps.open_url`` of
the app's *own* scheme, and that raises a SpringBoard ``Open in "<app>"?``
confirmation which:

* is not in the app's accessibility tree (``ui.tree`` refuses while it is up),
* is not dismissed by ``input.tap``, ``apps.terminate``, ``apps.launch`` or
  ``input.key home``,
* survives an app relaunch and follows the screen, and
* leaves the app un-queryable (``Cannot verify the foreground application``)
  until the machine is rebooted.

So the fuzz is off by default: the schemes are inventoried for a manual pass,
and the destructive delivery only runs when the operator opts in.
"""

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
_EVIDENCE = "evidence/interfaces/url-schemes.json"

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


def _app_alive(session: Any, binary_name: str, pid: int | None) -> bool:
    """Whether the app's process is still up (a crash = gone).

    Match on the launch pid (robust when the process name differs from the
    executable) or the executable name, so a name mismatch never reads as a
    crash.
    """
    try:
        listing = session.call("processes.list", {"filter": binary_name, "limit": 20})
    except Vphone2Error:
        return True  # unknown: never turn a failed probe into a crash claim
    processes = listing.get("processes", [])
    if pid is not None and any(p.get("pid") == pid for p in processes):
        return True
    return any(str(p.get("name")) == binary_name for p in processes)


def _inventory_finding(ctx: CheckContext, exported: list[str], reason: str) -> Finding:
    return Finding(
        id="url-scheme-1",
        check=_NAME,
        title=f"{len(exported)} exported URL scheme(s) not automatically fuzzed",
        masvs_refs=("MASVS-PLATFORM",),
        severity="info",
        status="needs-manual-review",
        evidence=(Path(_EVIDENCE),),
        notes=(
            f"Exported schemes: {', '.join(exported)}. {reason} Deep-link input "
            "validation needs a manual pass; set url_scheme_fuzz = true to force the "
            "automated fuzz (it can wedge the guest)."
        ),
        preview=", ".join(exported),
        mastg_refs=("MASTG-TEST-0370",),
    )


def _run(ctx: CheckContext) -> list[Finding]:
    session = ctx.guest
    if session is None:
        raise RuntimeError("url-scheme-fuzz: no vphone 2.x guest in context")
    exported = schemes(ctx.plist_path)
    if not exported:
        return []
    if not ctx.url_scheme_fuzz:
        ctx.run.artifact("interfaces/url-schemes.json").write_text(
            json.dumps(
                {
                    "schemes": exported,
                    "fuzzed": False,
                    "reason": "delivery is opt-in (url_scheme_fuzz); the guest's "
                    "self-scheme confirmation cannot be dismissed",
                },
                indent=2,
            )
        )
        return [
            _inventory_finding(
                ctx,
                exported,
                "Automated delivery is skipped because opening the app's own scheme "
                'raises a SpringBoard "Open in <app>?" confirmation that no control '
                "primitive can dismiss.",
            )
        ]

    binary_name = ctx.binary_path.name
    launched = None
    with suppress(Vphone2Error):
        launched = session.launch(ctx.bundle_id)  # ensure it runs so "alive" is meaningful
    pid = launched.pid if launched is not None else None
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
            alive = _app_alive(session, binary_name, pid)
            entry["alive"] = alive
            if not alive:
                entry["crashed"] = True
                crashed.append(entry)
            results.append(entry)
    ctx.run.artifact("interfaces/url-schemes.json").write_text(
        json.dumps({"schemes": exported, "fuzzed": True, "results": results}, indent=2)
    )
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
                "in a URL-scheme handler. Review evidence/interfaces/url-schemes.json."
            ),
            preview=", ".join(sorted({str(r["scheme"]) for r in crashed})),
            mastg_refs=("MASTG-TEST-0370",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Fuzz exported URL schemes with malformed deep links (opt-in delivery)",
    masvs_refs=("MASVS-PLATFORM",),
    requires=frozenset({CAP_APP, CAP_GUEST}),
    run=_run,
    mastg_refs=("MASTG-TEST-0370",),
)
