from __future__ import annotations

from pathlib import Path

from dokimos.env.vphone2.prefetch import cache_name, prefetch


def test_cache_name_matches_vphone():
    # The exact URL the 27.2 fixture pins; its name was read off a real
    # ~/.vphone/ipsws after a build, so this pins the replication.
    url = (
        "https://updates.cdn-apple.com/2026FallFCS/c6c0afa0-c002-45b9-ad4c-d2db3bfa30ac/"
        "iPhone17,3_27.2_24B119_Restore.ipsw"
    )
    assert cache_name(url) == "iPhone17_3_27.2_24B119_Restore-8fdab001a9d5.ipsw"


def _valid_ipsw(path: Path) -> None:
    """A minimal IPSW-shaped zip: a BuildManifest the hit check reads."""
    import zipfile

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("BuildManifest.plist", "<plist/>")


def test_prefetch_skips_a_valid_cached_source(tmp_path):
    url = "https://example.invalid/x/iPhone17,3_27.2_24B119_Restore.ipsw"
    dest = tmp_path / cache_name(url)
    _valid_ipsw(dest)
    calls: list = []
    out = prefetch([url], cache_dir=tmp_path, download_fn=lambda *a, **k: calls.append(a))
    assert out == [dest] and calls == []


def test_prefetch_redownloads_an_unvalidated_cache(tmp_path):
    # A truncated/orphan file has no zip manifest — re-download it rather than
    # let `fw prepare` fail on the whole build.
    url = "https://example.invalid/x/y.ipsw"
    dest = tmp_path / cache_name(url)
    dest.write_bytes(b"truncated")
    seen: list = []

    def fake_download(source, dest_, *, connections):
        seen.append(source)
        _valid_ipsw(Path(dest_))

    prefetch([url], cache_dir=tmp_path, download_fn=fake_download)
    assert seen == [url]


def test_prefetch_downloads_a_missing_source(tmp_path):
    url = "https://example.invalid/x/y.ipsw"
    seen: list = []

    def fake_download(source, dest, *, connections):
        seen.append((source, connections))
        Path(dest).write_bytes(b"data")

    out = prefetch([url], cache_dir=tmp_path, connections=8, download_fn=fake_download)
    assert out == [tmp_path / cache_name(url)]
    assert seen == [(url, 8)]
    assert out[0].read_bytes() == b"data"
