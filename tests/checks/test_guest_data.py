from __future__ import annotations

from pathlib import Path

from dokimos.checks import pasteboard, sensitive_logging, snapshot
from dokimos.checks.context import CAP_APP, CAP_GUEST, CheckContext
from dokimos.env.vphone2.session import VphoneSession
from dokimos.evidence.store import RunStore
from tests.env.vphone2._fakes import FakeRpc

TOKEN = "tok_guest-data-fixture-abcdef123456"


def _ctx(
    tmp_path: Path,
    session: VphoneSession,
    *,
    container: str | None = None,
    url_scheme_fuzz: bool = False,
) -> CheckContext:
    return CheckContext(
        run=RunStore(base_dir=tmp_path / "runs").create("t"),
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        guest=session,
        container_path=container,
        capabilities=frozenset({CAP_APP, CAP_GUEST}),
        url_scheme_fuzz=url_scheme_fuzz,
    )


def test_sensitive_logging_flags_credentials(tmp_path: Path) -> None:
    session = VphoneSession(
        FakeRpc({"logs.syslog": {"entries": [{"message": f"login token: {TOKEN}"}]}})
    )
    ctx = _ctx(tmp_path, session)
    findings = sensitive_logging.CHECK.run(ctx)
    assert len(findings) == 1 and findings[0].status == "confirmed"
    assert ctx.run.artifact("logs/syslog-hits.json").is_file()


def test_sensitive_logging_clean_log_is_empty(tmp_path: Path) -> None:
    session = VphoneSession(FakeRpc({"logs.syslog": {"entries": [{"message": "hi"}]}}))
    assert sensitive_logging.CHECK.run(_ctx(tmp_path, session)) == []


def test_pasteboard_flags_credentials(tmp_path: Path) -> None:
    # The pasteboard is a shared OS resource, so the check flags it for review
    # rather than confirming app attribution.
    session = VphoneSession(FakeRpc({"clipboard.get": {"has_text": True, "text": TOKEN}}))
    findings = pasteboard.CHECK.run(_ctx(tmp_path, session))
    assert len(findings) == 1 and findings[0].status == "needs-manual-review"


def test_pasteboard_empty_is_empty(tmp_path: Path) -> None:
    session = VphoneSession(FakeRpc({"clipboard.get": {"has_text": False, "text": ""}}))
    assert pasteboard.CHECK.run(_ctx(tmp_path, session)) == []


def test_background_snapshot_flags_a_ktx(tmp_path: Path) -> None:
    root = "/c/Library/SplashBoard/Snapshots/app - {DEFAULT GROUP}"
    session = VphoneSession(
        FakeRpc(
            {
                "files.list": {
                    "entries": [{"path": f"{root}/snap@3x.ktx", "size": 10, "is_directory": False}],
                    "truncated": False,
                }
            }
        )
    )
    findings = snapshot.CHECK.run(_ctx(tmp_path, session, container="/c"))
    assert len(findings) == 1 and findings[0].status == "needs-manual-review"


def test_background_snapshot_absent_is_empty(tmp_path: Path) -> None:
    session = VphoneSession(FakeRpc({"files.list": {"entries": [], "truncated": False}}))
    assert snapshot.CHECK.run(_ctx(tmp_path, session, container="/c")) == []


def test_background_snapshot_missing_dir_degrades(tmp_path: Path) -> None:
    # A missing Snapshots dir (the app was never suspended) makes files.list
    # refuse; that must be no-finding, not an errored check.
    from dokimos.env.vphone2.errors import GuestError

    session = VphoneSession(FakeRpc({"files.list": GuestError("no such file", code="not_found")}))
    assert snapshot.CHECK.run(_ctx(tmp_path, session, container="/c")) == []


def test_url_scheme_parses_schemes(tmp_path: Path) -> None:
    import plistlib

    from dokimos.checks.url_scheme import schemes

    (tmp_path / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleURLTypes": [{"CFBundleURLSchemes": ["beta", "alpha"]}]})
    )
    assert schemes(tmp_path / "Info.plist") == ["alpha", "beta"]


def _scheme_plist(tmp_path: Path) -> None:
    import plistlib

    (tmp_path / "p").write_bytes(
        plistlib.dumps({"CFBundleURLTypes": [{"CFBundleURLSchemes": ["vx"]}]})
    )


def test_url_scheme_default_is_inventory_only(tmp_path: Path) -> None:
    # Delivery is opt-in: by default the schemes are recorded, never opened.
    from dokimos.checks import url_scheme

    _scheme_plist(tmp_path)
    rpc = FakeRpc({})
    session = VphoneSession(rpc)
    findings = url_scheme.CHECK.run(_ctx(tmp_path, session))
    assert len(findings) == 1 and findings[0].severity == "info"
    assert findings[0].status == "needs-manual-review"
    assert "vx" in findings[0].preview
    assert rpc.calls == []  # no open_url / launch was attempted


def test_url_scheme_fuzz_flags_a_crash(tmp_path: Path) -> None:
    from dokimos.checks import url_scheme

    _scheme_plist(tmp_path)
    session = VphoneSession(
        FakeRpc({"apps.launch": {}, "apps.open_url": {}, "processes.list": {"processes": []}})
    )
    findings = url_scheme.CHECK.run(_ctx(tmp_path, session, url_scheme_fuzz=True))
    assert len(findings) == 1 and findings[0].severity == "high"


def test_url_scheme_survives_is_clean(tmp_path: Path) -> None:
    from dokimos.checks import url_scheme

    _scheme_plist(tmp_path)
    session = VphoneSession(
        FakeRpc(
            {
                "apps.launch": {},
                "apps.open_url": {},
                "processes.list": {"processes": [{"name": "b", "pid": 1}]},
            }
        )
    )
    assert url_scheme.CHECK.run(_ctx(tmp_path, session, url_scheme_fuzz=True)) == []
