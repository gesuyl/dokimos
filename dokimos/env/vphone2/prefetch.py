"""Warm vphone's shared IPSW cache ahead of a build.

``fw prepare`` downloads each IPSW sequentially and only then extracts it, so a
cold ``vm create`` blocks on ~14 GB of network before it starts. vphone keys its
cache by a name derived from the source URL
(``<48-char stem>-<sha256(url)[:12]>.ipsw``, ``VPhoneIPSWCache.cacheName``), so
we can drop the pinned IPSWs into ``~/.vphone/ipsws`` ourselves — several range
connections per file, the two files in parallel — and ``fw prepare`` then finds
them cached and skips the download (it still extracts).
"""

from __future__ import annotations

import hashlib
import os
import threading
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from dokimos.env.vphone2.bundle import VPHONE_ROOT
from dokimos.env.vphone2.errors import Vphone2Error

IPSW_CACHE = VPHONE_ROOT / "ipsws"
_ALLOWED = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-._")


def cache_name(url: str) -> str:
    """vphone's cache file name for ``url`` (``VPhoneIPSWCache.cacheName``)."""
    base = urlsplit(url).path.rsplit("/", 1)[-1]
    stem = base[:-5] if base.lower().endswith(".ipsw") else base
    safe = "".join(char if char in _ALLOWED else "_" for char in stem[:48])
    suffix = hashlib.sha256(url.encode()).hexdigest()[:12]
    return f"{safe or 'firmware'}-{suffix}.ipsw"


def _probe(url: str, *, timeout: float) -> tuple[int, bool]:
    request = urllib.request.Request(url, method="HEAD")  # noqa: S310 — a pinned https URL
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        size = int(response.headers.get("Content-Length", 0) or 0)
        ranges = response.headers.get("Accept-Ranges", "").lower() == "bytes"
    return size, ranges


def _segment(url: str, start: int, end: int, fd: int, *, timeout: float, errors: list) -> None:
    try:
        request = urllib.request.Request(  # noqa: S310 — a pinned https URL
            url, headers={"Range": f"bytes={start}-{end}"}
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            offset = start
            while True:
                chunk = response.read(1 << 20)
                if not chunk:
                    break
                os.pwrite(fd, chunk, offset)
                offset += len(chunk)
    except Exception as exc:  # noqa: BLE001 — surfaced by the caller
        errors.append(exc)


def download(url: str, dest: Path, *, connections: int = 16, timeout: float = 120.0) -> None:
    """Download ``url`` to ``dest`` atomically, ``connections`` range requests at once."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    size, ranges = _probe(url, timeout=timeout)
    partial = dest.with_name(dest.name + ".partial")
    try:
        if size and ranges and connections > 1:
            with partial.open("wb") as handle:
                handle.truncate(size)
            fd = os.open(partial, os.O_WRONLY)
            try:
                step = (size + connections - 1) // connections
                errors: list = []
                threads = []
                for index in range(connections):
                    start = index * step
                    end = min(size - 1, start + step - 1)
                    if start > end:
                        break
                    thread = threading.Thread(
                        target=_segment,
                        args=(url, start, end, fd),
                        kwargs={"timeout": timeout, "errors": errors},
                    )
                    thread.start()
                    threads.append(thread)
                for thread in threads:
                    thread.join()
                if errors:
                    raise Vphone2Error(f"download of {url} failed", diagnosis=str(errors[0])[:300])
            finally:
                os.close(fd)
        else:
            urllib.request.urlretrieve(url, partial)  # noqa: S310 — a pinned https URL
        actual = partial.stat().st_size
        if size and actual != size:
            raise Vphone2Error(
                f"{url} downloaded {actual} of {size} bytes", diagnosis="retry the prefetch"
            )
        partial.replace(dest)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise


def prefetch(
    sources: Sequence[str],
    *,
    cache_dir: Path = IPSW_CACHE,
    connections: int = 16,
    download_fn: Callable[..., None] = download,
    on_line: Callable[[str], None] | None = None,
) -> list[Path]:
    """Download every source into ``cache_dir`` (skipping ones already cached).

    The sources download in parallel; each uses ``connections`` range requests.
    """
    say = on_line or (lambda _text: None)
    results: dict[str, Path] = {}
    errors: list[Exception] = []
    lock = threading.Lock()

    def one(url: str) -> None:
        dest = cache_dir / cache_name(url)
        try:
            if dest.is_file():
                say(f"cached   {dest.name}")
            else:
                say(f"fetching {dest.name}  ({connections} connections)")
                download_fn(url, dest, connections=connections)
                say(f"done     {dest.name}")
            with lock:
                results[url] = dest
        except Exception as exc:  # noqa: BLE001
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=one, args=(url,)) for url in sources]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]
    return [results[url] for url in sources]
