"""Find secrets written to plaintext storage during the drive."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_SSH, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint, redact
from dokimos.report.model import Finding

# tok_/sk_ prefixed keys, Bearer headers, JWT prefixes, each followed by a
# credential-shaped run. Deliberately conservative: a hit is close enough to
# token material that storing it in plaintext is worth a confirmed finding.
# The match INCLUDES the transport prefix (redaction needs the full span);
# _fingerprints strips it so the same token fingerprints identically bare
# and inside a header (correlation/dedup).
_TOKEN = re.compile(r"(?:tok_|sk_|Bearer\s|eyJ)[A-Za-z0-9_.\-]{12,}")

_NAME = "storage-plaintext"
_EVIDENCE = "evidence/storage/diff.json"
_PREVIEW_MAX = 200


def _load(label: str, path: Path | None) -> dict[str, Any]:
    if path is None:
        raise RuntimeError(f"storage-plaintext: no '{label}' snapshot in context")
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"storage-plaintext: unreadable '{label}' snapshot {path}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"storage-plaintext: '{label}' snapshot {path} is not a JSON object")
    return data


def _digest(value: Any) -> str:
    """Content hash deciding new-or-changed for texts/plists (not paths)."""
    blob = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def _value_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _preview(text: str, matches: list[str]) -> str:
    # redact(text, matches) — the `redact(content, [content])`-style masking
    # from the plan, scoped to the matched tokens; the generic patterns then
    # catch any other credential-shaped run. Truncation happens after
    # redaction, so it can never expose a value.
    masked = redact(text, matches)
    return masked if len(masked) <= _PREVIEW_MAX else masked[: _PREVIEW_MAX - 3] + "..."


def _fingerprints(matches: list[str]) -> list[str]:
    # Drop the transport prefix: "Bearer <tok>" and the bare "<tok>" are the
    # same credential and must share one fingerprint.
    return [fingerprint(m.removeprefix("Bearer ")) for m in matches]


def _run(ctx: CheckContext) -> list[Finding]:
    before = _load("before", ctx.snapshots.get("before"))
    after = _load("after", ctx.snapshots.get("after"))

    container = str(after.get("container") or before.get("container") or "")
    prefix = container.rstrip("/") + "/"

    def _rel(path: str) -> str:
        # files[].path is absolute in the guest; texts/plists are already rel.
        return path[len(prefix) :] if path.startswith(prefix) else path

    before_files: dict[str, Any] = {str(f.get("path")): f for f in before.get("files") or []}

    def _in_diff(entry: Any) -> bool:
        # New path -> diff. Same path -> sha256 when BOTH sides have one
        # (oversized pulls are capped in snapshots.py, so entries over the
        # cap are hashless); when either side lacks a sha256 the diff is
        # path+size only — never a KeyError on the hashless schema.
        prior = before_files.get(str(entry.get("path")))
        if prior is None:
            return True
        after_sha, before_sha = entry.get("sha256"), prior.get("sha256")
        if after_sha is not None and before_sha is not None:
            return after_sha != before_sha
        return entry.get("size") != prior.get("size")

    files_new = [
        {
            "path": str(f.get("path")),
            "relpath": _rel(str(f.get("path"))),
            "size": f.get("size"),
            "sha256": f.get("sha256"),
        }
        for f in after.get("files") or []
        if _in_diff(f)
    ]

    before_texts: dict[str, Any] = before.get("texts") or {}
    after_texts: dict[str, Any] = after.get("texts") or {}
    before_plists: dict[str, Any] = before.get("plists") or {}
    after_plists: dict[str, Any] = after.get("plists") or {}

    findings: list[Finding] = []
    texts_flagged: list[dict[str, Any]] = []
    for rel in sorted(after_texts):
        text = after_texts[rel]
        if not isinstance(text, str):
            continue
        if rel in before_texts and _digest(before_texts[rel]) == _digest(text):
            continue  # unchanged — not part of the diff
        matches = _TOKEN.findall(text)
        if not matches:
            continue
        sha = hashlib.sha256(text.encode()).hexdigest()
        texts_flagged.append(
            {
                "relpath": rel,
                "sha256": sha,
                "size_bytes": len(text),
                "fingerprints": _fingerprints(matches),
                "preview": _preview(text, matches),
            }
        )
        findings.append(
            Finding(
                id=f"storage-file-{len(texts_flagged)}",
                check=_NAME,
                title=f"Plaintext token material written to {rel}",
                masvs_refs=("MASVS-STORAGE-1",),
                severity="high",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes=(
                    f"{rel} new-or-changed in the after snapshot "
                    f"(size {len(text)} bytes, sha256 {sha}); token "
                    f"fingerprint(s): {', '.join(_fingerprints(matches))}"
                ),
                preview=_preview(text, matches),
                mastg_refs=("MASTG-TEST-0302",),
            )
        )

    plists_flagged: list[dict[str, Any]] = []
    prefs_seen = 0
    for rel in sorted(after_plists):
        plist = after_plists[rel]
        if not isinstance(plist, dict):
            continue
        # Per-KEY change detection: a changed sibling (theme flip, counter
        # bump) must not flag a token key whose value is byte-identical to
        # the before snapshot — findings claim only what was observed.
        prior = before_plists.get(rel)
        before_values: dict[str, Any] = prior if isinstance(prior, dict) else {}
        keys: dict[str, Any] = {}
        for key in sorted(plist):
            if key in before_values and _digest(before_values[key]) == _digest(plist[key]):
                continue  # value unchanged — not part of the diff
            value_text = _value_text(plist[key])
            matches = _TOKEN.findall(value_text)
            if not matches:
                continue
            keys[key] = {
                "fingerprints": _fingerprints(matches),
                "preview": _preview(value_text, matches),
            }
            prefs_seen += 1
            findings.append(
                Finding(
                    id=f"storage-pref-{prefs_seen}",
                    check=_NAME,
                    title=f"Plaintext token material in preference '{key}'",
                    masvs_refs=("MASVS-STORAGE-1",),
                    severity="high",
                    status="confirmed",
                    evidence=(Path(_EVIDENCE),),
                    notes=(
                        f"{rel}['{key}'] new-or-changed in the after snapshot; "
                        f"token fingerprint(s): {', '.join(_fingerprints(matches))}"
                    ),
                    preview=_preview(value_text, matches),
                    mastg_refs=("MASTG-TEST-0302",),
                )
            )
        if keys:
            plists_flagged.append({"relpath": rel, "keys": keys})

    ctx.run.artifact("storage/diff.json").write_text(
        json.dumps(
            {
                "container": container,
                "files_new": files_new,
                "texts_flagged": texts_flagged,
                "plists_flagged": plists_flagged,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return findings


CHECK = Check(
    name=_NAME,
    description="Before/after app-container diff: token-like material written in plaintext",
    masvs_refs=("MASVS-STORAGE-1",),
    requires=frozenset({CAP_APP, CAP_SSH}),
    run=_run,
    mastg_refs=("MASTG-TEST-0302",),
)
