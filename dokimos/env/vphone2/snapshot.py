"""2.x guest storage snapshot + keychain readers (over the vphoned RPC API).

The checks consume these values, not the transport: :func:`snapshot_container`
writes the **same JSON shape** ``dokimos.pipeline.plist_codec`` does, so
``checks/storage.py`` runs unchanged on the 2.x substrate. Replaces the SSH
``find``/``scp`` path with ``apps.data_dir`` + ``files.list`` + ``files.read``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import plistlib
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.session import VphoneSession
from dokimos.pipeline.plist_codec import PLIST_ENCODING, encode_plist_values

# Keep oversized files in the inventory (listed, not pulled) — same bound as 1.x.
MAX_PULL_BYTES = 4 * 1024 * 1024
_READ_LIMIT = 512 * 1024
_PREFERENCES_PREFIX = "Library/Preferences/"


class SnapshotError(Exception):
    def __init__(self, message: str, *, diagnosis: str) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


def locate_data_container(session: VphoneSession, bundle_id: str) -> str | None:
    """The app's data container path, straight from ``apps.data_dir``."""
    try:
        result = session.call("apps.data_dir", {"bundle_id": bundle_id})
    except Vphone2Error:
        return None
    path = result.get("data_path") if isinstance(result, dict) else None
    return str(path) if path else None


def list_files(session: VphoneSession, container: str) -> list[tuple[str, int | None]]:
    """Every regular file under ``container`` (recursive), sorted, with size or None."""
    entries: list[tuple[str, int | None]] = []
    stack = [container]
    while stack:
        directory = stack.pop()
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {"path": directory, "limit": 500}
            if cursor:
                params["cursor"] = cursor
            try:
                page = session.call("files.list", params)
            except Vphone2Error as exc:
                raise SnapshotError(
                    f"container listing failed: {directory}",
                    diagnosis=f"files.list refused: {exc}",
                ) from exc
            for entry in page.get("entries", []):
                # `files.list` entries carry `type` (file/dir/link), not
                # is_directory/is_symlink — reading those never recursed, so the
                # inventory was only ever the container's top level.
                kind = entry.get("type")
                path = str(entry.get("path", ""))
                if not path:
                    continue
                if kind == "dir":
                    stack.append(path)
                    continue
                if kind != "file":  # a symlink (or an unknown kind) is not a file
                    continue
                size = entry.get("size")
                entries.append((path, int(size) if isinstance(size, int) else None))
            cursor = page.get("next_cursor")
            if not page.get("truncated") or not cursor:
                break
    entries.sort(key=lambda item: item[0])
    return entries


def read_bytes(session: VphoneSession, path: str, size: int | None) -> bytes:
    """All bytes of one guest file, paging past the reply-size cap."""
    limit = max(1, min(size, MAX_PULL_BYTES)) if size else _READ_LIMIT
    offset = 0
    chunks: list[bytes] = []
    while True:
        result = session.call(
            "files.read", {"path": path, "offset": offset, "limit": limit, "binary": True}
        )
        content = result.get("content", "")
        encoding = result.get("encoding")
        chunks.append(base64.b64decode(content) if encoding == "base64" else str(content).encode())
        if not result.get("truncated"):
            break
        next_offset = result.get("next_offset")
        if next_offset is None:
            break
        offset = int(next_offset)
    return b"".join(chunks)


def flush_preferences(session: VphoneSession) -> None:
    """Best-effort cfprefsd flush, mirroring the 1.x ``killall -TERM cfprefsd``.

    NSUserDefaults writes sit in cfprefsd until it flushes; SIGTERM flushes
    before exit and launchd restarts it. Never raises — a failed flush degrades
    the snapshot, it does not fail the run.
    """
    with contextlib.suppress(Vphone2Error):
        listing = session.call("processes.list", {"filter": "cfprefsd", "limit": 20})
        for process in listing.get("processes", []):
            pid = process.get("pid")
            if isinstance(pid, int):
                with contextlib.suppress(Vphone2Error):
                    session.call("processes.kill", {"pid": pid, "signal": "TERM", "force": True})


def snapshot_container(
    session: VphoneSession, container: str, out: Path, *, max_text_bytes: int = 65536
) -> Path:
    """Capture the bounded file inventory + fingerprints and write the JSON snapshot."""
    listing = list_files(session, container)
    files: list[dict[str, str | int]] = []
    texts: dict[str, str] = {}
    plists: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    for path, size in listing:
        rel = _relpath(path, container)
        if size is None:
            skipped.append({"path": path, "error": "guest file size unavailable"})
            continue
        if size > MAX_PULL_BYTES:
            files.append({"path": path, "size": size})
            continue
        try:
            data = read_bytes(session, path, size)
        except Vphone2Error as exc:  # per-file race: record, continue
            skipped.append({"path": path, "error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        files.append({"path": path, "size": size, "sha256": hashlib.sha256(data).hexdigest()})
        if rel.startswith(_PREFERENCES_PREFIX) and rel.endswith(".plist"):
            with contextlib.suppress(ValueError, ExpatError, AttributeError, IndexError):
                plist = plistlib.loads(data)
                if isinstance(plist, dict):
                    plists[rel] = encode_plist_values(plist)
                    continue
        if len(data) <= max_text_bytes:
            with contextlib.suppress(UnicodeDecodeError):
                texts[rel] = data.decode("utf-8")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "container": container,
                "files": files,
                "texts": texts,
                "plists": plists,
                "plist_encoding": PLIST_ENCODING,
                "skipped": skipped,
            },
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return out


def keychain_items(session: VphoneSession, *, item_class: str = "genp") -> list[dict[str, Any]]:
    """Generic-password rows with their accessibility ``protection`` code.

    The 2.x keychain database view reports accessibility as a short code
    (``dk`` = always, ``dku`` = always-this-device-only) in ``protection`` --
    the same values the 1.x Frida query surfaced as ``kSecAttrAccessible*``.
    """
    result = session.call("keychain.list", {"class": item_class})
    rows: list[dict[str, Any]] = []
    for item in result.get("items", []):
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "class": item.get("class"),
                "group": item.get("group"),
                "accessGroup": item.get("accessGroup"),
                "protection": item.get("protection"),
                "valueSize": item.get("valueSize"),
            }
        )
    return rows


def _relpath(path: str, container: str) -> str:
    prefix = container.rstrip("/") + "/"
    return path[len(prefix) :] if path.startswith(prefix) else path
