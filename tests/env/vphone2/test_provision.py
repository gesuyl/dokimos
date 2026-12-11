from __future__ import annotations

import json
from pathlib import Path

import pytest

from dokimos.env.vphone2.cli import LaunchpadCLI, LaunchpadStatus
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.provision import (
    ensure_bundle,
    ensure_host_setup,
    ensure_launchpad_app,
    host_status,
    provision_host,
)
from tests.env.vphone2._fakes import FakeRunner, ok


def _status(
    *,
    host_ready: bool = True,
    helper: str = "ready (22)",
    developer_tools: bool = True,
    default_bundle: str | None = "2.19.0",
    bundle_ready: bool = True,
) -> LaunchpadStatus:
    return LaunchpadStatus(
        host_ready=host_ready,
        helper=helper,
        default_bundle=default_bundle,
        active_bundle=default_bundle,
        bundle_ready=bundle_ready,
        can_install_bundles=True,
        machines=0,
        running=0,
        libraries=(),
        developer_tools=developer_tools,
    )


class _Session:
    """A duck-typed stand-in for the LaunchpadCLI surface the tiers use."""

    def __init__(self, statuses: list[LaunchpadStatus], versions: set[str] | None = None):
        self._statuses = statuses
        self._versions = set(versions or ())
        self.installed: list[str] = []
        self.verified: list[str] = []
        self.defaulted: list[str] = []

    def status(self) -> LaunchpadStatus:
        return self._statuses.pop(0) if len(self._statuses) > 1 else self._statuses[0]

    def bundle_versions(self) -> set[str]:
        return set(self._versions)

    def bundle_install_release(self, version: str) -> None:
        self.installed.append(version)
        self._versions.add(version)

    def bundle_verify(self, version: str) -> None:
        self.verified.append(version)

    def bundle_set_default(self, version: str) -> None:
        self.defaulted.append(version)


# -- tier 1: the app ---------------------------------------------------------


def test_ensure_launchpad_app_present_is_a_verifiable_pass(tmp_path: Path) -> None:
    outcome = ensure_launchpad_app(find_cli=lambda: "/Apps/x/vphone-launchpad-cli")
    assert outcome.ok and outcome.tier == "launchpad-app"
    assert "/Apps/x/vphone-launchpad-cli" in outcome.detail


def test_ensure_launchpad_app_installs_when_absent(tmp_path: Path) -> None:
    installed = tmp_path / "vphone-launchpad-cli"
    outcome = ensure_launchpad_app(find_cli=lambda: None, install=lambda: installed)
    assert outcome.ok and str(installed) in outcome.detail


def test_install_launchpad_app_unpacks_and_installs(tmp_path: Path) -> None:
    import shutil
    import zipfile

    from dokimos.env.vphone2.provision import install_launchpad_app

    app = "vphone-launchpad.app"
    member = f"{app}/Contents/MacOS/vphone-launchpad-cli"
    archive = tmp_path / "asset.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(member, "#!/bin/sh\n")

    def fake_download(url: str, dest: Path) -> None:
        assert url.endswith("vphone-launchpad-2.19.0-notarized.zip")
        shutil.copy(archive, dest)

    cli = install_launchpad_app(
        url="https://github.com/Lakr233/vphone-cli/releases/download/2.19.0/"
        "vphone-launchpad-2.19.0-notarized.zip",
        install_root=tmp_path / "Applications",
        find_cli=lambda: None,
        download=fake_download,
    )
    assert cli.is_file()
    assert cli == tmp_path / "Applications" / app / "Contents" / "MacOS" / "vphone-launchpad-cli"


def test_install_launchpad_app_reuses_an_existing_install(tmp_path: Path) -> None:
    from dokimos.env.vphone2.provision import install_launchpad_app

    def boom(url: str, dest: Path) -> None:
        raise AssertionError("it must not download when the app is already found")

    cli = install_launchpad_app(
        url="https://x/y.zip",
        install_root=tmp_path,
        find_cli=lambda: "/already/vphone-launchpad-cli",
        download=boom,
    )
    assert str(cli) == "/already/vphone-launchpad-cli"


def test_ensure_launchpad_app_failure_names_the_release(tmp_path: Path) -> None:
    def boom() -> Path:
        raise Vphone2Error("no network")

    outcome = ensure_launchpad_app(find_cli=lambda: None, install=boom)
    assert not outcome.ok and outcome.tier == "launchpad-app"
    assert "releases/tag/2.19.0" in (outcome.remediation or "")


# -- tier 1: Host Setup ------------------------------------------------------


def test_host_gap_names_developer_tools_before_the_helper() -> None:
    assert _status(helper="missing", developer_tools=False).host_gap == "Developer Tools access"
    assert "privileged helper" in _status(host_ready=False, helper="missing").host_gap


def test_ensure_host_setup_ready_does_not_open_the_app() -> None:
    session = _Session([_status()])
    outcome = ensure_host_setup(session, open_app=lambda: pytest.fail("opened"))
    assert outcome.ok and outcome.tier == "host-setup"


def test_ensure_host_setup_opens_the_app_and_waits_until_ready() -> None:
    session = _Session(
        [
            _status(host_ready=False, helper="missing", developer_tools=False),
            _status(),  # after the user finishes Host Setup
        ]
    )
    opened: list[bool] = []
    outcome = ensure_host_setup(
        session, open_app=lambda: opened.append(True), interval=0, sleep=lambda _: None
    )
    assert outcome.ok and opened == [True]


def test_ensure_host_setup_timeout_blocks_with_the_missing_item() -> None:
    session = _Session([_status(host_ready=False, helper="missing")])
    outcome = ensure_host_setup(
        session, open_app=lambda: None, timeout=0, interval=0, sleep=lambda _: None
    )
    assert not outcome.ok
    assert "privileged helper" in outcome.detail
    assert "Host Setup" in (outcome.remediation or "")


# -- tier 2: the bundle ------------------------------------------------------


def test_ensure_bundle_installs_verifies_and_pins(tmp_path: Path) -> None:
    session = _Session([_status(default_bundle=None)], versions=set())
    outcome = ensure_bundle(session, "2.19.0")  # type: ignore[arg-type]
    assert outcome.ok and outcome.tier == "bundle"
    assert session.installed == ["2.19.0"]
    assert session.verified == ["2.19.0"]
    assert session.defaulted == ["2.19.0"]


def test_ensure_bundle_installed_and_default_still_verifies() -> None:
    # Regression: `bundle verify` re-arms the in-memory AMFI allowlist, which is
    # lost when amfid restarts, so an installed+default bundle must still verify
    # (skipping it let a create be blocked by AMFI on an otherwise "ready" host).
    session = _Session([_status()], versions={"2.19.0"})
    outcome = ensure_bundle(session, "2.19.0")  # type: ignore[arg-type]
    assert outcome.ok
    assert session.installed == []  # no re-download
    assert session.verified == ["2.19.0"] and session.defaulted == ["2.19.0"]


def test_ensure_bundle_error_is_a_diagnosis_not_a_lying_pass() -> None:
    class Boom(_Session):
        def bundle_verify(self, version: str) -> None:
            raise Vphone2Error("AMFI refused")

    session = Boom([_status(default_bundle="2.18.0")], versions={"2.19.0"})
    outcome = ensure_bundle(session, "2.19.0")  # type: ignore[arg-type]
    assert not outcome.ok
    assert "bundle install-release 2.19.0" in (outcome.remediation or "")


# -- readiness + orchestration ----------------------------------------------


def test_host_status_is_read_only(tmp_path: Path) -> None:
    session = _Session([_status()], versions={"2.19.0"})
    report = host_status(
        bundle_version="2.19.0",
        cli=session,
        find_cli=lambda: "/x/vphone-launchpad-cli",  # type: ignore[arg-type]
    )
    assert report.ok
    assert [o.tier for o in report.outcomes] == ["launchpad-app", "host-setup", "bundle"]
    assert session.installed == [] and session.defaulted == []  # nothing acted


def test_host_status_app_missing_stops_early() -> None:
    report = host_status(bundle_version="2.19.0", cli=None, find_cli=lambda: None)
    assert not report.ok
    blocker = report.first_blocker
    assert blocker is not None and blocker.tier == "launchpad-app"
    assert "vm setup" in (blocker.remediation or "")


def test_host_status_unpinned_bundle_is_reported() -> None:
    session = _Session([_status(default_bundle="2.18.0")], versions={"2.18.0"})
    report = host_status(
        bundle_version="2.19.0",
        cli=session,
        find_cli=lambda: "/x/vphone-launchpad-cli",  # type: ignore[arg-type]
    )
    blocker = report.first_blocker
    assert blocker is not None and blocker.tier == "bundle"
    assert "vm create --bundle 2.19.0" in (blocker.remediation or "")


def test_provision_host_stops_at_the_first_blocker() -> None:
    def boom() -> Path:
        raise Vphone2Error("offline")

    report = provision_host(bundle_version="2.19.0", find_cli=lambda: None, install=boom)
    assert [o.tier for o in report.outcomes] == ["launchpad-app"]


def test_provision_host_runs_tier_one_then_tier_two() -> None:
    session = _Session([_status()], versions=set())
    report = provision_host(
        bundle_version="2.19.0",
        find_cli=lambda: "/x/vphone-launchpad-cli",
        cli=session,  # type: ignore[arg-type]
        open_app=lambda: None,
    )
    assert report.ok
    assert [o.tier for o in report.outcomes] == ["launchpad-app", "host-setup", "bundle"]
    assert session.installed == ["2.19.0"]


# -- LaunchpadCLI: status + bundle commands ---------------------------------


def test_status_parses_developer_tools() -> None:
    payload = {
        "hostReady": False,
        "helper": "missing",
        "developerTools": False,
        "bundleReady": False,
    }
    cli = LaunchpadCLI(FakeRunner([ok(json.dumps(payload))]), binary="vp")
    status = cli.status()
    assert status.developer_tools is False
    assert status.host_gap == "Developer Tools access"


def test_bundle_versions_tolerates_objects_and_strings() -> None:
    runner = FakeRunner([ok(json.dumps([{"version": "2.19.0"}, "2.18.0"]))])
    cli = LaunchpadCLI(runner, binary="vp")
    assert cli.bundle_versions() == {"2.19.0", "2.18.0"}
    assert runner.calls[0] == ["vp", "bundle", "list"]


def test_bundle_install_release_runs_foreground(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    class _Proc:
        returncode = 0

    monkeypatch.setattr(
        "dokimos.env.vphone2.cli._run_foreground",
        lambda args, **kw: calls.append(list(args)) or _Proc(),
    )
    LaunchpadCLI(binary="vp").bundle_install_release("2.19.0")
    assert calls == [["vp", "bundle", "install-release", "2.19.0"]]


def test_bundle_set_default_is_captured_not_printed() -> None:
    # set-default re-runs the host check and would print its JSON to the
    # terminal; the terminal must stay clean, so it is captured like verify.
    runner = FakeRunner([ok(json.dumps({"default": True}))])
    cli = LaunchpadCLI(runner, binary="vp")
    cli.bundle_set_default("2.19.0")
    assert runner.calls[0] == ["vp", "bundle", "set-default", "2.19.0"]


def test_bundle_verify_captures_and_returns_the_result() -> None:
    # `bundle verify` re-arms the AMFI allowlist and reports the host preflight;
    # callers need that result without it being dumped onto the terminal.
    runner = FakeRunner([ok(json.dumps({"preflight": "passed", "cdhashes": {"vphone-vm": "x"}}))])
    cli = LaunchpadCLI(runner, binary="vp")
    assert cli.bundle_verify("2.19.0")["preflight"] == "passed"
    assert runner.calls[0] == ["vp", "bundle", "verify", "2.19.0"]


def test_bundle_verify_failure_raises() -> None:
    runner = FakeRunner([ok("", stderr="host checks failed", returncode=1)])
    with pytest.raises(Vphone2Error) as excinfo:
        LaunchpadCLI(runner, binary="vp").bundle_verify("2.19.0")
    assert "bundle verify 2.19.0" in str(excinfo.value)
