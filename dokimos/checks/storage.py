"""Find secrets written to plaintext storage during the drive."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_STORAGE, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint, redact
from dokimos.pipeline.plist_codec import PLIST_ENCODING, encode_plist_values, plist_report_value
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


def _preference_values(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    plists = {
        rel: value
        for rel, value in (snapshot.get("plists") or {}).items()
        if isinstance(value, dict)
    }
    if snapshot.get("plist_encoding") == PLIST_ENCODING:
        return plists
    # Legacy JSON used bare dictionaries, including any literal keys now used as tags.
    return {rel: encode_plist_values(value) for rel, value in plists.items()}


def _inventory(snapshot: dict[str, Any], key: str, container: str) -> dict[str, dict[str, Any]]:
    prefix = str(snapshot.get("container") or container).rstrip("/") + "/"
    return {str(entry["path"]).removeprefix(prefix): entry for entry in snapshot.get(key) or []}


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
    before_files = _inventory(before, "files", container)
    before_skipped = _inventory(before, "skipped", container)
    after_files = _inventory(after, "files", container)
    before_texts: dict[str, Any] = before.get("texts") or {}
    after_texts: dict[str, Any] = after.get("texts") or {}
    before_plists = _preference_values(before)
    after_plists = _preference_values(after)
    has_baseline_inventory = isinstance(before.get("files"), list)
    before_paths = (
        before_files.keys() | before_skipped.keys() | before_texts.keys() | before_plists.keys()
    )
    comparisons_unavailable: list[dict[str, str]] = []

    def _is_new(rel: str) -> bool:
        return has_baseline_inventory and rel not in before_paths

    def _in_diff(rel: str, entry: dict[str, Any]) -> bool:
        prior = before_files.get(rel)
        if prior is None:
            return _is_new(rel)
        # Size remains comparable when either snapshot could only inventory the path.
        after_sha, before_sha = entry.get("sha256"), prior.get("sha256")
        if after_sha is not None and before_sha is not None:
            return after_sha != before_sha
        return entry.get("size") != prior.get("size")

    def _needs_comparison(rel: str, representation: str, *, comparable: bool) -> bool:
        prior = before_files.get(rel, {})
        baseline_sha = prior.get("sha256")
        if baseline_sha is not None and baseline_sha == after_files.get(rel, {}).get("sha256"):
            return False
        if comparable or _is_new(rel):
            return True
        if rel in before_skipped:
            reason = "baseline file could not be read"
        elif rel in before_files and baseline_sha is None:
            reason = "baseline contents were not pulled"
        elif representation == "file" and rel in before_files:
            reason = "after snapshot contents were not pulled"
        elif has_baseline_inventory or rel in before_paths:
            reason = f"baseline {representation} comparison is unavailable"
        else:
            reason = "baseline inventory is unavailable"
        comparisons_unavailable.append(
            {"relpath": rel, "representation": representation, "reason": reason}
        )
        return False

    files_new = [
        {
            "path": str(f["path"]),
            "relpath": rel,
            "size": f.get("size"),
            "sha256": f.get("sha256"),
        }
        for rel, f in after_files.items()
        if _in_diff(rel, f)
    ]

    for rel in sorted(after_files.keys() - after_texts.keys() - after_plists.keys()):
        baseline_sha = before_files.get(rel, {}).get("sha256")
        after_sha = after_files[rel].get("sha256")
        _needs_comparison(
            rel, "file", comparable=baseline_sha is not None and after_sha is not None
        )

    findings: list[Finding] = []
    texts_flagged: list[dict[str, Any]] = []
    for rel in sorted(after_texts.keys() - after_plists.keys()):
        text = after_texts[rel]
        if not isinstance(text, str):
            continue
        prior_text = before_texts.get(rel)
        if not _needs_comparison(
            rel, "text", comparable=isinstance(prior_text, str) and rel not in before_plists
        ):
            continue
        if prior_text == text:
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
                )
                + (f" {ctx.drive_note}" if ctx.drive_note else ""),
                preview=_preview(text, matches),
                mastg_refs=("MASTG-TEST-0302",),
            )
        )

    plists_flagged: list[dict[str, Any]] = []
    prefs_seen = 0
    for rel, plist in sorted(after_plists.items()):
        if not _needs_comparison(rel, "plist", comparable=rel in before_plists):
            continue
        # Per-KEY change detection: a changed sibling (theme flip, counter
        # bump) must not flag a token key whose value is byte-identical to
        # the before snapshot — findings claim only what was observed.
        before_values = before_plists.get(rel, {})
        keys: dict[str, Any] = {}
        for key, value in sorted(plist.items()):
            encoded = json.dumps(value, sort_keys=True)
            if key in before_values and json.dumps(before_values[key], sort_keys=True) == encoded:
                continue  # value unchanged — not part of the diff
            value_text = (
                value
                if isinstance(value, str)
                else json.dumps(plist_report_value(value), sort_keys=True)
            )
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
                    )
                    + (f" {ctx.drive_note}" if ctx.drive_note else ""),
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
                "comparisons_unavailable": comparisons_unavailable,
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
    requires=frozenset({CAP_APP, CAP_STORAGE}),
    run=_run,
    mastg_refs=("MASTG-TEST-0302",),
)
