from pathlib import Path

from dokimos.net.process import ADDON, APPLE_IGNORE_HOSTS


def test_addon_path_is_absolute_and_resolves_from_any_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # pytest may run from the repo root; users do not
    addon = Path(ADDON)
    assert addon.is_absolute()
    assert addon.is_file()


def test_mitm_argv_carries_apple_ignore_hosts(tmp_path):
    from dokimos.net.process import _mitm_argv

    argv = _mitm_argv(8080, tmp_path / "mitm")
    set_flags = [a for a in argv if a.startswith("ignore_hosts=")]
    assert len(set_flags) == 1
    assert set_flags[0] == "ignore_hosts=" + ",".join(APPLE_IGNORE_HOSTS)
    assert "mitmdump" in argv and "-s" in argv


def test_mitm_argv_pins_the_confdir(tmp_path):
    from dokimos.net.process import _mitm_argv

    confdir = tmp_path / "state" / "mitm"
    argv = _mitm_argv(8080, confdir)
    assert f"confdir={confdir}" in argv
    i = argv.index(f"confdir={confdir}")
    assert argv[i - 1] == "--set"  # one --set argument, not a stray token


def test_apple_ignore_hosts_pinned():
    assert APPLE_IGNORE_HOSTS == (
        r"^(.+\.)?apple\.com:",
        r"^(.+\.)?apple\.com\.edgesuite\.net:",
        r"^(.+\.)?itunes\.com:",
        r"^(.+\.)?icloud\.com:",
        r"^(.+\.)?icloud\.com\.cn:",
        r"^(.+\.)?icloud-content\.com:",
        r"^(.+\.)?mzstatic\.com:",
        r"^(.+\.)?cdn-apple\.com:",
        r"^(.+\.)?apple-cloudkit\.com:",
        r"^(.+\.)?apple-livephotoskit\.com:",
        r"^(.+\.)?apple-mapkit\.com:",
        r"^(.+\.)?apple-dns\.net:",
        r"^(.+\.)?apzones\.com:",
        r"^(.+\.)?axm-usercontent-apple\.com:",
        r"^(.+\.)?appleschoolcontent\.com:",
        r"^(.+\.)?vertexsmb\.com:",
        r"^token\.safebrowsing\.apple:",
        r"^app-site-association\.networking\.apple:",
        r"^apple-relay\.cloudflare\.com:",
        r"^apple-relay\.fastly-edge\.com:",
        r"^([a-z0-9-]+\.)?digicert\.(com|cn):",
    )


def test_apple_ignore_hosts_covers_the_docs_daemon_hosts():
    # The wedge-hypothesis daemon population (research §4): activation /
    # push / IDS / store traffic must all land inside the bypass.
    import re

    joined = "|".join(APPLE_IGNORE_HOSTS)
    for host_port in (
        "gdmf.apple.com:443",  # software update
        "api.ess.apple.com:443",  # identity services
        "setup.icloud.com:443",  # setup assistant
        "itunes.apple.com:443",  # itunesstored
        "s.mzstatic.com:443",
        "updates.cdn-apple.com:80",
        "ocsp.apple.com:80",
    ):
        assert re.search(joined, host_port), host_port


def test_mitm_argv_chains_an_upstream_proxy(tmp_path):
    from dokimos.net.process import _mitm_argv

    argv = _mitm_argv(8080, tmp_path / "mitm", upstream="http://127.0.0.1:8080")
    assert argv[argv.index("--mode") + 1] == "upstream:http://127.0.0.1:8080"


def test_mitm_argv_without_upstream_has_no_mode(tmp_path):
    from dokimos.net.process import _mitm_argv

    assert "--mode" not in _mitm_argv(8080, tmp_path / "mitm")
