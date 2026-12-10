import plistlib
import zipfile
from pathlib import Path

import pytest

from dokimos.intake.install import InstallResult, _OneFileServer, install_ipa, verify_container


class FakeSsh:
    def __init__(self, containers: list[str] | None = None, fail_uiopen=False):
        self.containers = containers or []
        self.commands: list[str] = []
        self.fail_uiopen = fail_uiopen
        self.files: dict[str, bytes] = {}

    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        from dokimos.intake.install import TROLLSTORE_HELPER

        if cmd.startswith(TROLLSTORE_HELPER) and self.fail_uiopen:
            return 127, "", "bash: No such file or directory"
        if "uiopen" in cmd and self.fail_uiopen:
            return 127, "", "uiopen: command not found"
        if "uicache -l" in cmd:
            hits = [c for c in self.containers]
            if hits:
                return 0, "\n".join(f"{c} : /path/{c}.app" for c in hits) + "\n", ""
            return 1, "", ""
        return 0, "", ""

    def put_file(self, local, remote):
        self.files[remote] = Path(local).read_bytes()

    def put_directory(self, local_dir, remote_dir):
        for f in Path(local_dir).rglob("*"):
            if f.is_file():
                self.files[f"{remote_dir}/{f.name}"] = f.read_bytes()


def _write_demo_ipa(ipa_path, executable: bytes = b"MH\x00") -> None:
    """A minimal but well-formed IPA: parseable Info.plist + fake executable."""
    plist = plistlib.dumps(
        {"CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": "DemoApp"}
    )
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plist)
        zf.writestr("Payload/Demo.app/DemoApp", executable)  # fake executable


def test_verify_container_polls_until_present():
    ssh = FakeSsh(containers=["other.app", "com.example.demo"])
    path = verify_container(ssh, "com.example.demo", timeout=5)
    assert path == "/path/com.example.demo.app"


def test_verify_container_rejects_similar_bundle_ids(monkeypatch):
    import dokimos.intake.install as install_mod

    ssh = FakeSsh(containers=["com.example.demo.preview"])
    timestamps = iter((0.0, 0.1, 1.1))
    monkeypatch.setattr(install_mod.time, "monotonic", lambda: next(timestamps))
    monkeypatch.setattr(install_mod.time, "sleep", lambda _: None)
    assert verify_container(ssh, "com.example.demo", timeout=1) is None


def test_auto_route_falls_back_to_ldid_when_trollstore_unavailable(tmp_path):
    ipa = tmp_path / "Demo.ipa"
    _write_demo_ipa(ipa)

    ssh = FakeSsh(containers=["com.example.demo"], fail_uiopen=True)
    result = install_ipa("auto", ssh, ipa, "com.example.demo", "127.0.0.1", eviction_guard=0.0)
    assert result.ok is True
    assert result.route == "ldid"  # fell back
    # TrollStore was genuinely attempted first (not skipped), against a URL on
    # the NAT ip with the server's ephemeral port (not a wildcard bind)...
    assert any(
        "apple-magnifier://install?url=http://127.0.0.1:" in c and c.endswith("/Demo.ipa'")
        for c in ssh.commands
    )
    # ...and the ldid route actually ran its commands.
    assert any("uicache" in c for c in ssh.commands)
    assert any("ldid" in c for c in ssh.commands)
    assert isinstance(result, InstallResult)


def test_explicit_trollstore_failure_is_reported_not_swallowed(tmp_path):
    ipa = tmp_path / "Demo.ipa"
    _write_demo_ipa(ipa)
    ssh = FakeSsh(containers=[], fail_uiopen=True)
    result = install_ipa(
        "trollstore", ssh, ipa, "com.example.demo", "127.0.0.1", eviction_guard=0.0
    )
    assert result.ok is False
    assert result.route == "trollstore"
    assert result.container_path is None


def test_one_file_server_binds_the_requested_host(tmp_path):
    """F4: the IPA server must bind the NAT ip, never the LAN-wide wildcard."""
    ipa = tmp_path / "Demo.ipa"
    ipa.write_bytes(b"MH\x00")
    with _OneFileServer(ipa, "127.0.0.1") as server:
        assert server._httpd.server_address[0] == "127.0.0.1"
        assert server.port > 0
    # 203.0.113.x is TEST-NET-3 — never assigned locally, so binding it fails.
    # A wildcard (0.0.0.0) bind would succeed here; the host-specific one must not.
    with pytest.raises(OSError):
        _OneFileServer(ipa, "203.0.113.99")


def test_trollstore_sheet_tap_is_blind_and_panel_scaled(monkeypatch):
    """The sheet tap is screenshot-free: one fixed panel-scaled coordinate, no
    frame read, stopping early once the registry settles."""
    import dokimos.intake.install as install_mod
    from dokimos.env.screen import PANEL_FALLBACK

    monkeypatch.setattr(install_mod.time, "sleep", lambda _: None)
    taps: list[tuple[int, int]] = []

    class Sock:
        def tap(self, x, y):
            taps.append((x, y))

    class Ssh:
        def __init__(self):
            self.reads = 0

        def run(self, cmd, timeout=None):
            self.reads += 1
            if self.reads >= 2:  # the app appears on the registry's 2nd read
                return 0, "com.example.demo : /path/Demo.app\n", ""
            return 1, "", ""

    install_mod._tap_trollstore_install(Sock(), Ssh(), "com.example.demo")
    x, y = int(0.744 * PANEL_FALLBACK[0]), int(0.901 * PANEL_FALLBACK[1])
    assert taps and all(t == (x, y) for t in taps)
    assert len(taps) == 2, "stops as soon as the registry shows the app"


def test_trollstore_sheet_tap_no_socket_is_a_noop(monkeypatch):
    import dokimos.intake.install as install_mod

    monkeypatch.setattr(install_mod.time, "sleep", lambda _: None)
    install_mod._tap_trollstore_install(None, object(), "com.example.demo")  # must not raise


def test_trollstorehelper_primary_route(tmp_path):
    from dokimos.intake.install import TROLLSTORE_HELPER, install_ipa

    class HelperSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            self.commands.append(cmd)
            if cmd.startswith(TROLLSTORE_HELPER):
                return 0, "", ""
            if "uicache -l" in cmd:
                return 0, "com.example.demo : /path/Demo.app\n", ""
            return 0, "", ""

    ipa = tmp_path / "x.ipa"
    ipa.write_bytes(b"PK")
    ssh = HelperSsh(containers=["com.example.demo"])
    result = install_ipa(
        "trollstore", ssh, ipa, "com.example.demo", "192.168.64.1", eviction_guard=0.0
    )
    assert result.ok is True
    assert any(TROLLSTORE_HELPER in c for c in ssh.commands)
    assert not any("uiopen" in c for c in ssh.commands)  # fallback never fired


def test_trollstore_falls_back_when_helper_missing(tmp_path):
    from dokimos.intake.install import TROLLSTORE_HELPER, install_ipa

    class NoHelperSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            self.commands.append(cmd)
            if cmd.startswith(TROLLSTORE_HELPER):
                return 127, "", "bash: No such file or directory"
            if "uiopen" in cmd:
                return 0, "", ""
            if "uicache -l" in cmd:
                return 0, "com.example.demo : /path/Demo.app\n", ""
            return 0, "", ""

    ipa = tmp_path / "x.ipa"
    ipa.write_bytes(b"PK")
    ssh = NoHelperSsh(containers=["com.example.demo"])
    result = install_ipa(
        "trollstore", ssh, ipa, "com.example.demo", "127.0.0.1", eviction_guard=0.0
    )
    assert result.ok is True
    assert any("uiopen" in c for c in ssh.commands)


def test_install_ipa_reinstalls_when_registration_evicted(monkeypatch):
    import dokimos.intake.install as install_mod
    from dokimos.intake.install import InstallResult, install_ipa

    attempts = []
    verifies = []

    def fake_install(ssh, ipa_path, host_nat_ip, bundle_id, sock=None):
        attempts.append("trollstore")
        return InstallResult(True, "trollstore", "helper rc 0", "/cnt")

    def fake_verify(ssh, bundle_id, timeout=180.0):
        verifies.append(len(verifies))
        # first re-check: EVICTED; every check after the reinstall: present
        return None if len(verifies) == 1 else "/cnt"

    monkeypatch.setattr(install_mod, "_trollstore_install", fake_install)
    monkeypatch.setattr(install_mod, "verify_container", fake_verify)
    monkeypatch.setattr(install_mod.time, "sleep", lambda s: None)

    result = install_ipa("trollstore", None, Path("x.ipa"), "b", "h", eviction_guard=1.0)
    assert result.ok is True
    assert len(attempts) == 2  # initial + one reinstall
    assert "reinstall 2" in result.detail


def test_install_ipa_gives_up_after_bounded_reinstalls(monkeypatch):
    import dokimos.intake.install as install_mod
    from dokimos.intake.install import InstallResult, install_ipa

    attempts = []

    def fake_install(ssh, ipa_path, host_nat_ip, bundle_id, sock=None):
        attempts.append("trollstore")
        return InstallResult(True, "trollstore", "helper rc 0", "/cnt")

    monkeypatch.setattr(install_mod, "_trollstore_install", fake_install)
    monkeypatch.setattr(install_mod, "verify_container", lambda *a, **k: None)
    monkeypatch.setattr(install_mod.time, "sleep", lambda s: None)

    result = install_ipa("trollstore", None, Path("x.ipa"), "b", "h", eviction_guard=1.0)
    assert result.ok is False
    assert len(attempts) == 3  # bounded: initial + two reinstalls
    assert "reconciliation" in result.detail


@pytest.mark.parametrize(
    ("route", "trollstore_ok", "reused_vm", "guard", "probe", "should_probe", "should_skip"),
    [
        ("trollstore", True, True, 90, "settled", True, True),
        ("auto", True, True, 90, "settled", True, True),
        ("auto", False, True, 90, "settled", False, False),
        ("ldid", True, True, 90, "settled", False, False),
        ("trollstore", True, False, 90, "settled", False, False),
        ("trollstore", False, True, 90, "settled", False, True),
        ("trollstore", True, True, 0, "settled", False, True),
        ("trollstore", True, True, 90, "young", True, False),
        ("trollstore", True, True, 90, "bad-clock", True, False),
        ("trollstore", True, True, 90, "future-boot", True, False),
        ("trollstore", True, True, 90, "similar-bundle", True, False),
        ("trollstore", True, True, 90, "empty-registry", True, False),
        ("trollstore", True, True, 90, "command-failed", True, False),
        ("trollstore", True, True, 90, "unreachable", True, False),
    ],
)
def test_install_guard_on_reused_vm(
    monkeypatch, route, trollstore_ok, reused_vm, guard, probe, should_probe, should_skip
):
    from unittest.mock import Mock

    import dokimos.intake.install as install_mod
    from dokimos.env.ssh import ReconnectingSsh
    from dokimos.intake.install import InstallResult

    def fake_trollstore(*args, **kwargs):
        return InstallResult(trollstore_ok, "trollstore", "helper result", "/path/Demo.app")

    def fake_ldid(*args, **kwargs):
        return InstallResult(True, "ldid", "ldid result", "/path/Demo.app")

    times = {"young": "1479", "bad-clock": "1480 seconds", "future-boot": "999"}
    registration = {
        "similar-bundle": "com.example.demo.other : /path/Demo.app",
        "empty-registry": "",
    }
    out = (
        "{ sec = 1000, usec = 0 } Thu Jan 1 00:16:40 1970\n"
        f"{times.get(probe, '1480')}\n"
        f"{registration.get(probe, 'com.example.demo : /path/Demo.app')}\n"
    )
    client = Mock()
    client.run.return_value = (1 if probe == "command-failed" else 0, out, "")
    if probe == "unreachable":
        client.run.side_effect = OSError("SSH unavailable")
    reconnect = Mock(return_value=client)
    ssh = ReconnectingSsh(client, reconnect=reconnect)
    verify = Mock(return_value="/path/Demo.app")
    sleep = Mock()
    monkeypatch.setattr(install_mod, "_trollstore_install", fake_trollstore)
    monkeypatch.setattr(install_mod, "_ldid_install", fake_ldid)
    monkeypatch.setattr(install_mod, "verify_container", verify)
    monkeypatch.setattr(install_mod.time, "sleep", sleep)

    result = install_ipa(
        route,
        ssh,
        Path("x.ipa"),
        "com.example.demo",
        "192.168.64.1",
        eviction_guard=guard,
        reused_vm=reused_vm,
    )

    assert result.ok is (route != "trollstore" or trollstore_ok)
    assert client.run.call_count == int(should_probe)
    if should_probe:
        client.run.assert_called_once_with("sysctl -n kern.boottime && date +%s && uicache -l", 5)
    reconnect.assert_not_called()
    if should_skip:
        sleep.assert_not_called()
        verify.assert_not_called()
    else:
        sleep.assert_called_once_with(guard)
        verify.assert_called_once_with(ssh, "com.example.demo", timeout=60)
