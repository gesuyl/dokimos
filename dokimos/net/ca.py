"""Identify the mitmproxy CA by its SHA-256 fingerprint."""

from __future__ import annotations

import base64
import hashlib
import shutil
from pathlib import Path

_CA_FILES = (
    "mitmproxy-ca.pem",
    "mitmproxy-ca-cert.pem",
    "mitmproxy-ca-cert.cer",
    "mitmproxy-ca-cert.p12",
)


def _ambient_dir() -> Path:
    # Resolved at CALL time (never a module-level constant): tests patch
    # Path.home and the patch must land.
    return Path.home() / ".mitmproxy"


def ensure_confdir(confdir: Path) -> Path:
    confdir.mkdir(parents=True, exist_ok=True)
    if (confdir / "mitmproxy-ca-cert.pem").exists():
        return confdir
    for name in _CA_FILES:
        src = _ambient_dir() / name
        if src.is_file():
            shutil.copy2(src, confdir / name)
    return confdir


def ca_fingerprint(pem: Path) -> str:
    body = "".join(pem.read_text().splitlines()[1:-1])
    der = base64.b64decode(body)
    return f"sha256:{hashlib.sha256(der).hexdigest()}"
