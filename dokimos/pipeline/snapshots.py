"""Find app data containers and capture guest storage snapshots."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import plistlib
import shlex
import string
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

MCMM_KEY = ".com.apple.mobile_container_manager.metadata.plist"

# Keep oversized files in the inventory and enforce deadlines on SSH transfers.
MAX_PULL_BYTES = 4 * 1024 * 1024
_PULL_TIMEOUT = 60.0
_LIST_TIMEOUT = 120.0

_APPLICATION_GLOB = "/var/mobile/Containers/Data/Application/*/"
_HEX_DIGITS = set(string.hexdigits)
_DIR_MARKER = "DIR:"
_PREFERENCES_PREFIX = "Library/Preferences/"
_FIND_RC_PREFIX = "FIND_RC:"
PLIST_ENCODING = "tagged-v1"
_PLIST_TAG = "$plist"

# cfprefsd keeps NSUserDefaults writes in memory and flushes the plist on its
# own schedule; a client-side -synchronize does NOT force the disk write. SIGTERM
# flushes the daemon before it exits (launchd restarts it on demand), so the
# on-disk plist reflects a just-written value. `sleep` lets the flush land before
# the caller reads the container.
_PREFS_FLUSH = "killall -TERM cfprefsd 2>/dev/null; sleep 1"
_PREFS_FLUSH_TIMEOUT = 15.0


class SnapshotError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def locate_data_container(ssh: Any, bundle_id: str, timeout: float = 60.0) -> str | None:
    """Find the data container whose metadata matches the bundle ID."""
    # Send metadata plists as hex so binary data survives the text SSH channel.
    cmd = (
        f"for d in {_APPLICATION_GLOB}; do "
        f'if [ -f "$d{MCMM_KEY}" ]; then echo "DIR:$d"; '
        f'xxd -p "$d{MCMM_KEY}" 2>/dev/null || od -An -tx1 -v "$d{MCMM_KEY}"; echo; fi; done'
    )
    rc, stdout, _ = ssh.run(cmd, timeout=timeout)
    if rc != 0:
        return None

    candidates: list[tuple[str, list[str]]] = []
    for line in stdout.splitlines():
        if line.startswith(_DIR_MARKER):
            candidates.append((line[len(_DIR_MARKER) :].strip(), []))
        elif candidates:
            hex_line = "".join(line.split())
            if hex_line and len(hex_line) % 2 == 0 and set(hex_line) <= _HEX_DIGITS:
                candidates[-1][1].append(hex_line)

    for directory, hex_parts in candidates:
        if (found := _container_if_match(directory, hex_parts, bundle_id)) is not None:
            return found
    return None


def flush_preferences(ssh: Any, *, timeout: float = _PREFS_FLUSH_TIMEOUT) -> None:
    """Best-effort: force cfprefsd to persist buffered preferences to disk.

    The guest's preference daemon holds NSUserDefaults writes in memory and
    flushes them lazily, so a container snapshot taken right after a drive can
    read a stale plist — the app's write not yet on disk — and miss a
    plaintext-storage finding (apps that call -synchronize still rely on the
    daemon for the actual write). SIGTERM flushes the daemon before it exits;
    launchd restarts it. Never raises: a failed flush degrades the snapshot, it
    does not fail the run.
    """
    with contextlib.suppress(Exception):
        ssh.run(_PREFS_FLUSH, timeout=timeout)


def snapshot_container(ssh: Any, container: str, out: Path, *, max_text_bytes: int = 65536) -> Path:
    """Capture a bounded file inventory and fingerprints, then write the JSON snapshot."""
    listing = _list_files(ssh, container)
    stage = Path(f"{out}.d")
    stage.mkdir(parents=True, exist_ok=True)

    files: list[dict[str, str | int]] = []
    texts: dict[str, str] = {}
    plists: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    for path, size in listing:
        if size is None:
            skipped.append({"path": path, "error": "guest file size unavailable"})
            continue
        rel = _relpath(path, container)
        if size > MAX_PULL_BYTES:
            # Oversized: record the listing entry (size still visible) and
            # move on — visibly hashless, never a silent drop, never a pull
            # that could block the run.
            files.append({"path": path, "size": size})
            continue
        local = stage / _flat_name(path)
        try:
            ssh.get_file(path, local, timeout=_PULL_TIMEOUT)
            data = local.read_bytes()
        except Exception as exc:  # noqa: BLE001 — per-file race: record, continue
            skipped.append({"path": path, "error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        files.append({"path": path, "size": size, "sha256": hashlib.sha256(data).hexdigest()})
        if rel.startswith(_PREFERENCES_PREFIX) and rel.endswith(".plist"):
            # Malformed XML can raise ExpatError or errors from plistlib's element handlers.
            with contextlib.suppress(ValueError, ExpatError, AttributeError, IndexError):
                plist = plistlib.loads(data)
                if isinstance(plist, dict):
                    plists[rel] = encode_plist_values(plist)
                    continue
        if len(data) <= max_text_bytes:
            # Binary body: still inventoried above, just not inlined as text.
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


def encode_plist_values(plist: dict[str, Any]) -> dict[str, Any]:
    """Keep preference keys as strings and tag values that JSON cannot represent."""
    return {key: _plist_value(value) for key, value in plist.items()}


def _plist_value(value: Any) -> Any:
    if isinstance(value, dict):
        encoded = encode_plist_values(value)
        if _PLIST_TAG in encoded:
            return {_PLIST_TAG: ["dict", encoded]}
        return encoded
    if isinstance(value, list):
        return [_plist_value(item) for item in value]
    if isinstance(value, datetime):
        return {_PLIST_TAG: ["date", value.isoformat()]}
    if isinstance(value, bytes):
        # Hex keeps the bytes reversible without generating text-token matches.
        return {_PLIST_TAG: ["data", value.hex()]}
    if isinstance(value, plistlib.UID):
        return {_PLIST_TAG: ["uid", value.data]}
    if isinstance(value, float) and not math.isfinite(value):
        return {_PLIST_TAG: ["real", repr(value)]}
    return value


def plist_report_value(value: Any) -> Any:
    """Project encoded values onto their plaintext fields for scanning and preview."""
    if isinstance(value, list):
        return [plist_report_value(item) for item in value]
    if not isinstance(value, dict):
        return value
    if _PLIST_TAG in value:
        tag = value[_PLIST_TAG]
        if not isinstance(tag, list) or len(tag) != 2:
            return "<typed plist value>"
        kind, payload = tag
        if kind == "data":
            return "<plist data>"
        if kind != "dict" or not isinstance(payload, dict):
            return "<typed plist value>"
        value = payload
    return {key: plist_report_value(item) for key, item in value.items()}


def _container_if_match(directory: str, hex_parts: list[str], bundle_id: str) -> str | None:
    if not directory or not hex_parts:
        return None
    try:
        # ValueError covers both a bad hex blob and plistlib's
        # InvalidFileException (not a plist) — either way, not our container.
        meta = plistlib.loads(bytes.fromhex("".join(hex_parts)))
    except ValueError:
        return None
    if isinstance(meta, dict) and meta.get("MCMMetadataIdentifier") == bundle_id:
        return directory
    return None


def _list_files(ssh: Any, container: str) -> list[tuple[str, int | None]]:
    # Use wc for byte counts because the guest uses GNU stat.
    # Preserve find's exit status separately from the listing loop.
    cmd = (
        f"files=$(find {shlex.quote(container)} -type f); frc=$?; "
        "printf '%s\\n' \"$files\" | while IFS= read -r f; do "
        '[ -n "$f" ] && printf \'%s|%s\\n\' "$f" "$(wc -c < "$f")"; done; '
        'echo "FIND_RC:$frc"'
    )
    try:
        rc, stdout, stderr = ssh.run(cmd, timeout=_LIST_TIMEOUT)
    except TimeoutError as exc:
        raise SnapshotError(
            f"container listing stalled: {container}",
            diagnosis=f"{exc} — the guest find/wc loop never finished; treat this "
            "snapshot as failed, never as an empty container",
        ) from exc
    if rc != 0:
        raise SnapshotError(
            f"container listing command failed (rc={rc}): {container}",
            diagnosis=f"guest exec failed: {stderr.strip()[:200]}",
        )
    entries: list[tuple[str, int | None]] = []
    prefix = container.rstrip("/") + "/"
    find_rc: int | None = None
    for line in stdout.splitlines():
        suffix = line.removeprefix(_FIND_RC_PREFIX)
        if suffix != line and suffix.isdigit():
            find_rc = int(suffix)
            continue
        path, _, size_part = line.rpartition("|")
        if not path:
            continue  # blank or path-less junk (e.g. a bare "28") — never get_file("")
        if path.startswith(prefix) and not size_part.strip():
            # find saw the path, but wc could not open it. Preserve its presence.
            entries.append((path, None))
            continue
        try:
            entries.append((path, int(size_part)))
        except ValueError:
            continue  # malformed line (odd filename) — skip, never crash
    if find_rc is None:
        raise SnapshotError(
            f"container listing sentinel missing: {container}",
            diagnosis="guest loop emitted no FIND_RC marker — exec output truncated?",
        )
    if find_rc != 0:
        raise SnapshotError(
            f"container listing failed (find rc={find_rc}): {container}",
            diagnosis=f"guest find failed: {stderr.strip()[:200]}",
        )
    entries.sort(key=lambda entry: entry[0])
    return entries


def _flat_name(remote_path: str) -> str:
    """Guest path -> one flat staging filename (no nested dirs, no escapes)."""
    return remote_path.lstrip("/").replace("/", "__")


def _relpath(path: str, container: str) -> str:
    # Normalize the trailing slash: locate_data_container returns one, but a
    # caller without it would leave a leading slash on every rel and silently
    # drop all Library/Preferences plists from the prefix test.
    prefix = container.rstrip("/") + "/"
    return path[len(prefix) :] if path.startswith(prefix) else path
