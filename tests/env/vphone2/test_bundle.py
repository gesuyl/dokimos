from __future__ import annotations

from pathlib import Path

import pytest

from dokimos.env.vphone2.bundle import (
    BUNDLES_ROOT,
    VPHONE_ROOT,
    Release,
    bundle_executable,
    bundle_path,
    ensure_bundle,
    library_root,
)
from dokimos.env.vphone2.errors import Vphone2Error


def _write_and_hash(dest: Path, data: bytes) -> str:
    """A `download` stand-in: write the bytes, return their sha256 (as the real one does)."""
    import hashlib

    dest.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _bundle_at(root: Path, version: str) -> Path:
    bundle = bundle_path(version, root=root)
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    bundle_executable(bundle, "vphone-cli").write_text("#!/bin/sh\n")
    return bundle


def test_ensure_bundle_short_circuits_when_present(tmp_path):
    _bundle_at(tmp_path, "2.19.0")
    called = []
    out = ensure_bundle(
        "2.19.0",
        root=tmp_path,
        fetch=lambda *a, **k: called.append("fetch"),
        download=lambda *a: called.append("download"),
        unpack=lambda *a: called.append("unpack"),
    )
    assert out == bundle_path("2.19.0", root=tmp_path)
    assert called == []  # no network when the bundle is already there


def test_ensure_bundle_verifies_sha256(tmp_path):
    payload = tmp_path / "VPhone-2.19.0.zip"
    payload.write_bytes(b"not the real bytes")
    rel = Release("2.19.0", "VPhone-2.19.0.zip", "https://example.invalid/x", "0" * 64)
    with pytest.raises(Vphone2Error) as exc:
        ensure_bundle(
            "2.19.0",
            root=tmp_path,
            fetch=lambda *a, **k: rel,
            download=lambda url, dest: _write_and_hash(dest, payload.read_bytes()),
            unpack=lambda archive, into: _bundle_at(into, "2.19.0"),
        )
    assert "sha256" in str(exc.value).lower()


def test_ensure_bundle_extracts_and_places(tmp_path):
    src = tmp_path / "unpacked"
    _bundle_at(src, "2.19.0")
    rel = Release("2.19.0", "VPhone-2.19.0.zip", "https://example.invalid/x", "")
    out = ensure_bundle(
        "2.19.0",
        root=tmp_path / "bundles",
        fetch=lambda *a, **k: rel,
        download=lambda url, dest: dest.write_bytes(b"zip"),
        unpack=lambda archive, into: bundle_path("2.19.0", root=src),
    )
    assert bundle_executable(out, "vphone-cli").is_file()


def test_bundle_executable_default_root_is_under_vphone():
    assert Path.home() / ".vphone" / "bundles" == BUNDLES_ROOT


def test_library_root_follows_the_vphone_root_and_defaults(monkeypatch):
    # One source of truth: <vphone_root>/machines, else the ~/.vphone default.
    monkeypatch.delenv("VPHONE_LIBRARY_ROOT", raising=False)
    assert library_root() == VPHONE_ROOT / "machines"
    assert library_root(Path("/opt/vphone")) == Path("/opt/vphone/machines")


def test_library_root_honors_vphone_library_root(monkeypatch, tmp_path):
    # vphone resolves the library root from VPHONE_LIBRARY_ROOT first
    # (VPhoneLibrary.defaultRoot); honor the same override.
    monkeypatch.setenv("VPHONE_LIBRARY_ROOT", str(tmp_path / "lib"))
    assert library_root() == tmp_path / "lib"
    assert library_root(Path("/opt/vphone")) == tmp_path / "lib"  # the override wins


def test_fetch_release_wraps_network_errors(monkeypatch):
    import urllib.error

    from dokimos.env.vphone2 import bundle as mod

    def boom(*_a, **_k):
        raise urllib.error.URLError("down")

    monkeypatch.setattr(mod.urllib.request, "urlopen", boom)
    with pytest.raises(Vphone2Error) as exc:
        mod.fetch_release("Lakr233/vphone-cli", "2.19.0")
    assert "release list" in str(exc.value).lower()
