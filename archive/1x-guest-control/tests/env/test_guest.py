import pytest

from dokimos.env.guest import GuestError, GuestLocator, host_nat_addr, refocus_app
from dokimos.host.runner import CommandResult


class RecordingSsh:
    def __init__(self, rc=0, raises=None):
        self.calls: list[tuple[str, float | None]] = []
        self.rc = rc
        self.raises = raises

    def run(self, cmd, timeout=None):
        self.calls.append((cmd, timeout))
        if self.raises is not None:
            raise self.raises
        return self.rc, "", ""


def test_refocus_app_issues_one_uiopen_by_bundleid():
    ssh = RecordingSsh()
    assert refocus_app(ssh, "com.dokimos.fixture") is True
    assert len(ssh.calls) == 1
    cmd, timeout = ssh.calls[0]
    assert cmd.endswith("uiopen --bundleid 'com.dokimos.fixture'")
    assert timeout == 15.0


def test_refocus_app_reports_rc_and_swallows_transport_errors():
    assert refocus_app(RecordingSsh(rc=1), "com.dokimos.fixture") is False
    assert (
        refocus_app(RecordingSsh(raises=RuntimeError("guest down")), "com.dokimos.fixture") is False
    )


class FakeVphone:
    pass  # resolve() only needs vm_root + log for now


class AlwaysClosed:
    def open(self, ip, port, timeout):
        return False


class AlwaysOpen:
    def open(self, ip, port, timeout):
        return True


def test_resolve_prefers_ip_from_serial_log(tmp_path):
    log = tmp_path / "vm.log"
    log.write_text(
        "boot: en0 up\nDHCP: lease 192.168.64.23 accepted\nsshd listening on 0.0.0.0:22222\n"
    )
    loc = GuestLocator(FakeVphone(), vm_root=tmp_path, prober=AlwaysOpen())
    assert loc.resolve("vm1", log) == "192.168.64.23"


def test_resolve_falls_back_to_arp_probe(tmp_path):
    log = tmp_path / "vm.log"
    log.write_text("no addresses here\n")

    class FakeRunner:
        def run(self, args, timeout=None):
            assert args[:2] == ["/usr/sbin/arp", "-a"]
            return CommandResult(
                args,
                0,
                "? (192.168.64.5) at a:b:c:d:e:f on en0 ifscope [ethernet]\n"
                "? (192.168.64.23) at f:e:d:c:b:a on en0 ifscope [ethernet]\n",
                "",
            )

    loc = GuestLocator(FakeVphone(), vm_root=tmp_path, prober=AlwaysOpen(), runner=FakeRunner())
    assert loc.resolve("vm1", log) == "192.168.64.5"  # first arp candidate that answers


def test_resolve_times_out_with_diagnosis(tmp_path):
    log = tmp_path / "vm.log"
    log.write_text("nothing useful\n")
    loc = GuestLocator(FakeVphone(), vm_root=tmp_path, prober=AlwaysClosed(), poll_interval=0.0)
    with pytest.raises(GuestError) as exc:
        loc.resolve("vm1", log, timeout=0.2)
    assert "192.168" in exc.value.diagnosis or "SSH" in exc.value.diagnosis


def test_host_nat_addr_from_route_and_ifconfig():
    class FakeRunner:
        def run(self, args, timeout=None):
            if args[:2] == ["/sbin/route", "get"]:
                return CommandResult(args, 0, "   route to: 192.168.64.23\ninterface: utun9\n", "")
            if args[0] == "/sbin/ifconfig":
                return CommandResult(
                    args, 0, "utun9: flags=...\n\tinet 192.168.64.1 --> 192.168.64.23\n", ""
                )
            raise AssertionError(args)

    assert host_nat_addr("192.168.64.23", FakeRunner()) == "192.168.64.1"


def test_resolve_prefers_latest_lease_in_log(tmp_path):
    log = tmp_path / "vm.log"
    log.write_text("lease 192.168.64.20 accepted\nrenew: 192.168.64.22\n")
    loc = GuestLocator(None, vm_root=tmp_path, prober=AlwaysOpen())
    assert loc.resolve("vm1", log, timeout=5) == "192.168.64.22"


class LaunchSsh:
    """uiopen succeeds; ps ax shows the app only after the Nth launch."""

    def __init__(self, spawn_after_launchs: int = 1):
        self.launches = 0
        self.spawn_after_launchs = spawn_after_launchs

    def run(self, cmd, timeout=None):
        if "uiopen --bundleid" in cmd:
            self.launches += 1
            return 0, "", ""
        if "ps ax" in cmd:
            if self.launches >= self.spawn_after_launchs:
                return 0, "  885 ?? Rs 0:00.07 /…/Fixture.app/Fixture\n", ""
            return 0, "", ""
        return 0, "", ""


def _fast_launch(monkeypatch):
    import dokimos.env.guest as guest

    monkeypatch.setattr(guest, "_LAUNCH_VERIFY_TIMEOUT", 0.02)
    monkeypatch.setattr(guest, "_LAUNCH_BACKOFFS", (0.0, 0.0, 0.0, 0.0))


def test_launch_app_without_marker_checks_rc_only():
    from dokimos.env.guest import launch_app

    class FailingSsh:
        def run(self, cmd, timeout=None):
            return 1, "", "uiopen: not found"

    with pytest.raises(GuestError) as exc:
        launch_app(FailingSsh(), "com.example.fixture")
    assert "uiopen" in str(exc.value) and exc.value.diagnosis


def test_launch_app_verifies_against_process_table(monkeypatch):
    from dokimos.env.guest import launch_app

    _fast_launch(monkeypatch)
    ssh = LaunchSsh(spawn_after_launchs=2)
    lines: list[str] = []
    launch_app(
        ssh, "com.example.fixture", marker="Fixture", poll_interval=0.0, on_attempt=lines.append
    )
    assert ssh.launches == 2, "the dropped first launch is retried"
    assert any("attempt 1: uiopen rc=0 but no process" in line for line in lines)
    assert any("attempt 2: process alive" in line for line in lines)


def test_launch_app_aborts_after_max_attempts(monkeypatch):
    from dokimos.env.guest import launch_app

    _fast_launch(monkeypatch)
    ssh = LaunchSsh(spawn_after_launchs=999)
    with pytest.raises(GuestError) as exc:
        launch_app(ssh, "com.example.fixture", marker="Fixture", poll_interval=0.0)
    assert ssh.launches == 4, "bounded retries, not an infinite loop"
    assert "never appeared" in str(exc.value)
    assert "process table" in exc.value.diagnosis


def test_launch_app_hooks_fire_around_each_attempt(monkeypatch):
    """The drive-layer seams: `before_launch` (registration self-heal) before
    EVERY uiopen, `between_attempts` (display nudge) once per retry."""
    from dokimos.env.guest import launch_app

    _fast_launch(monkeypatch)
    ssh = LaunchSsh(spawn_after_launchs=3)
    before: list[int] = []
    between: list[int] = []

    launch_app(
        ssh,
        "com.example.fixture",
        marker="Fixture",
        poll_interval=0.0,
        before_launch=lambda: before.append(ssh.launches),
        between_attempts=lambda: between.append(ssh.launches),
    )
    assert ssh.launches == 3
    assert before == [0, 1, 2], "registration checked before every uiopen"
    assert between == [1, 2], "one nudge per failed attempt, none after the last"
