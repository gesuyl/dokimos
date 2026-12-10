from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.env.provisioning import (
    DebError,
    golden_deb_paths,
    stage_extra_debs,
    verify_guest_tools,
)


class FakeDownloader:
    def __init__(self, contents: dict[str, bytes]):
        self.contents = contents
        self.fetched = 0

    def fetch(self, url, dest):
        if url not in self.contents:
            raise OSError(f"404 {url}")
        self.fetched += 1
        dest.write_bytes(self.contents[url])


AR_DEB = b"!<arch>\ndebian-binary   0           0\n"  # ar magic


def test_stage_extra_debs_downloads_into_vphone_cache(tmp_path):
    cfg = DokimosConfig(vphone_root=tmp_path)
    deb_list = Path("dokimos/provisioning/debs.list")
    original = deb_list.read_text() if deb_list.exists() else "# empty\n"
    try:
        deb_list.write_text(
            "# one url per line\nhttps://apt.procurs.us/example/uiopen_1.0_iphoneos-arm64.deb\n"
        )
        downloader = FakeDownloader(
            {"https://apt.procurs.us/example/uiopen_1.0_iphoneos-arm64.deb": AR_DEB}
        )
        staged = stage_extra_debs(cfg, downloader=downloader)
        assert staged == [tmp_path / "debs" / "uiopen_1.0_iphoneos-arm64.deb"]
        assert staged[0].exists()
    finally:
        deb_list.write_text(original)


def test_stage_rejects_non_ar_files(tmp_path):
    cfg = DokimosConfig(vphone_root=tmp_path)
    deb_list = Path("dokimos/provisioning/debs.list")
    original = deb_list.read_text() if deb_list.exists() else "# empty\n"
    try:
        deb_list.write_text("https://example.com/bad.deb\n")
        downloader = FakeDownloader({"https://example.com/bad.deb": b"html!"})
        with pytest.raises(DebError):
            stage_extra_debs(cfg, downloader=downloader)
    finally:
        deb_list.write_text(original)


def test_stage_reuses_cached_debs(tmp_path):
    cfg = DokimosConfig(vphone_root=tmp_path)
    deb_list = Path("dokimos/provisioning/debs.list")
    original = deb_list.read_text() if deb_list.exists() else "# empty\n"
    try:
        deb_list.write_text("https://apt.procurs.us/example/uiopen_1.0_iphoneos-arm64.deb\n")
        url = "https://apt.procurs.us/example/uiopen_1.0_iphoneos-arm64.deb"
        downloader = FakeDownloader({url: AR_DEB})
        first = stage_extra_debs(cfg, downloader=downloader)
        assert downloader.fetched == 1
        second = stage_extra_debs(cfg, downloader=downloader)
        assert downloader.fetched == 1  # cache hit on the second ensure: no re-fetch
        assert second == first == [tmp_path / "debs" / "uiopen_1.0_iphoneos-arm64.deb"]
    finally:
        deb_list.write_text(original)


def test_verify_guest_tools():
    class FakeSsh:
        def __init__(self, present):
            self.present = present

        def run(self, cmd, timeout=None):
            tool = cmd.split()[-1]
            return (0, f"/usr/bin/{tool}\n", "") if tool in self.present else (1, "", "")

    assert verify_guest_tools(FakeSsh({"uiopen", "curl", "ldid", "uicache"})) == {
        "uiopen": True,
        "curl": True,
        "ldid": True,
        "uicache": True,
    }
    assert verify_guest_tools(FakeSsh({"curl"}))["uiopen"] is False


def test_golden_deb_paths_globs_every_dokimos_package(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    guestd = build / "re.dokimos.guestd_0.1.0_iphoneos-arm64.deb"
    config = build / "re.dokimos.config_0.1.0_iphoneos-arm64.deb"
    guestd.write_bytes(AR_DEB)
    config.write_bytes(AR_DEB)
    (build / "other_1.0.deb").write_bytes(AR_DEB)  # not ours
    assert golden_deb_paths(build) == [config, guestd]
    assert golden_deb_paths(tmp_path / "missing") == []


def test_stage_extra_debs_stages_a_local_deb(tmp_path):
    cfg = DokimosConfig(vphone_root=tmp_path)
    src = tmp_path / "re.dokimos.guestd_0.1.0_iphoneos-arm64.deb"
    src.write_bytes(AR_DEB)
    deb_list = Path("dokimos/provisioning/debs.list")
    original = deb_list.read_text() if deb_list.exists() else "# empty\n"
    try:
        deb_list.write_text("# no urls\n")
        staged = stage_extra_debs(cfg, downloader=FakeDownloader({}), local=[src])
        assert staged == [tmp_path / "debs" / src.name]
        assert staged[0].read_bytes() == AR_DEB
    finally:
        deb_list.write_text(original)


def test_stage_extra_debs_requires_a_local_deb_when_asked(tmp_path):
    cfg = DokimosConfig(vphone_root=tmp_path)
    deb_list = Path("dokimos/provisioning/debs.list")
    original = deb_list.read_text() if deb_list.exists() else "# empty\n"
    try:
        deb_list.write_text("# no urls\n")
        with pytest.raises(DebError):
            stage_extra_debs(cfg, downloader=FakeDownloader({}), require_local=True)
        with pytest.raises(DebError):
            stage_extra_debs(
                cfg,
                downloader=FakeDownloader({}),
                local=[tmp_path / "nope.deb"],
                require_local=True,
            )
    finally:
        deb_list.write_text(original)


def test_url_downloader_sends_user_agent(monkeypatch, tmp_path):
    import dokimos.env.provisioning as prov

    captured = {}

    class FakeResponse:
        def read(self):
            return b"!<arch>\nfake"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    def fake_urlopen(request, timeout=None):
        captured["ua"] = request.headers.get("User-agent")
        return FakeResponse()

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)
    prov.UrlDownloader().fetch("https://example.com/x.deb", tmp_path / "x.deb")
    assert captured["ua"]
    assert "python-urllib" not in captured["ua"].lower()
    assert (tmp_path / "x.deb").read_bytes() == b"!<arch>\nfake"
