import pytest

from dokimos.env.guest import GuestError, launch_app


class UiopenSsh:
    """uiopen rc 0; the process table answers from a scripted list of ps
    outputs (empty string = the launch was silently dropped). `spawn_stats`
    scripts the spawn rider's STAT reads for the spawned pid (4242), one per
    read in order; omitted/None = that read is unreadable — the rider stays
    silent, its callers verify beyond ps (the plan's refinement)."""

    def __init__(self, ps_outputs: list[str] | None = None, spawn_stats: list[str] | None = None):
        self.ps_outputs = ps_outputs or [""]
        self.spawn_stats = list(spawn_stats) if spawn_stats is not None else None
        self.launches = 0
        self.ps_calls = 0
        self.stat_cmds: list[str] = []
        self.cont_cmds: list[str] = []

    def run(self, cmd, timeout=None):
        if "uiopen --bundleid" in cmd:
            self.launches += 1
            return 0, "", ""
        if "ps ax -o pid,stat" in cmd:  # the rider's STAT read (before the ps ax branch)
            self.stat_cmds.append(cmd)
            stat = self.spawn_stats.pop(0) if self.spawn_stats else None
            out = "" if stat is None else f" 4242 {stat}\n"
            return 0, out, ""
        if "kill -CONT" in cmd:
            self.cont_cmds.append(cmd)
            return 0, "", ""
        if "ps ax" in cmd:
            out = self.ps_outputs[min(self.ps_calls, len(self.ps_outputs) - 1)]
            self.ps_calls += 1
            return 0, out, ""
        return 0, "", ""


def _no_spawn_settle(monkeypatch):
    import dokimos.env.guest as guest

    monkeypatch.setattr(guest, "SPAWN_STOP_SETTLE", 0.0)


class FakeDevice:
    """frida-device-shaped fake for the fallback seam."""

    def __init__(self, spawn_raises: Exception | None = None):
        self.spawned: list[list[str]] = []
        self.resumed: list[int] = []
        self._spawn_raises = spawn_raises

    def spawn(self, programs):
        if self._spawn_raises is not None:
            raise self._spawn_raises
        self.spawned.append(list(programs))
        return 4242

    def resume(self, pid):
        self.resumed.append(pid)


def test_uiopen_route_process_verified_no_spawn():
    """ps shows the process ⇒ route uiopen; the frida device is untouched."""
    ssh = UiopenSsh(ps_outputs=["  885 ?? Rs 0:00.07 /…/Fixture.app/Fixture\n"])
    device = FakeDevice()
    result = launch_app(ssh, "com.example.fixture", device, verify_secs=0.5, poll_interval=0.0)
    # verified_by names the signal (launch-verify-accuracy); this fake has no
    # frontmost, so the ps tail ("fixture" matches ".../Fixture.app/Fixture")
    # carries it.
    assert result == {"route": "uiopen", "verified_by": "ps-tail"}
    assert device.spawned == [], "process alive — the frida route must stay untouched"


def test_frida_spawn_route_when_process_never_appears(monkeypatch):
    """The rollback-golden regression: uiopen rc 0, ps forever empty ⇒ the
    helper spawns + resumes the bundle through the frida device."""
    _no_spawn_settle(monkeypatch)
    ssh = UiopenSsh(ps_outputs=[""])
    device = FakeDevice()
    result = launch_app(ssh, "com.example.fixture", device, verify_secs=0.0, poll_interval=0.0)
    assert result == {"route": "frida-spawn"}
    assert device.spawned == [["com.example.fixture"]]
    assert device.resumed == [4242]


def test_frida_spawn_rider_conts_the_post_launch_stop(monkeypatch):
    """Every
    frida-spawned app on this guest is system-stopped (STAT T*) 1-2 s after
    launch — after resume the fallback reads the spawned pid's STAT over ssh,
    CONTs it ONCE, and re-verifies S* before reporting the route. No element
    read here: launch_app's callers verify beyond ps (frontmost/
    classify_screen) — the plan's recorded refinement."""
    _no_spawn_settle(monkeypatch)
    ssh = UiopenSsh(ps_outputs=[""], spawn_stats=["Ts", "Ss"])
    device = FakeDevice()
    result = launch_app(ssh, "com.example.fixture", device, verify_secs=0.0, poll_interval=0.0)
    assert result == {"route": "frida-spawn"}
    assert device.resumed == [4242]
    assert ssh.cont_cmds == ["kill -CONT 4242"]
    assert len(ssh.stat_cmds) == 2, "the verify read + the post-CONT re-read"


def test_frida_spawn_rider_still_stopped_raises_naming_the_stop(monkeypatch):
    """A stop surviving the CONT is a wedged launch, not a slow one — the
    existing GuestError shape with the stop named in the diagnosis."""
    _no_spawn_settle(monkeypatch)
    ssh = UiopenSsh(ps_outputs=[""], spawn_stats=["Ts", "Ts"])
    device = FakeDevice()
    with pytest.raises(GuestError) as exc:
        launch_app(ssh, "com.example.fixture", device, verify_secs=0.0, poll_interval=0.0)
    assert "still stopped" in str(exc.value)
    assert "STAT Ts" in exc.value.diagnosis
    assert "CONT" in exc.value.diagnosis
    assert ssh.cont_cmds == ["kill -CONT 4242"]
    assert len(ssh.stat_cmds) == 2


def test_spawn_failure_diagnosis_names_both_routes():
    ssh = UiopenSsh(ps_outputs=[""])
    device = FakeDevice(spawn_raises=RuntimeError("frida-server unreachable"))
    with pytest.raises(GuestError) as exc:
        launch_app(ssh, "com.example.fixture", device, verify_secs=0.0, poll_interval=0.0)
    assert "uiopen" in exc.value.diagnosis and "frida" in exc.value.diagnosis
    assert "frida-server unreachable" in exc.value.diagnosis


def test_marker_route_falls_back_after_retry_exhaustion(monkeypatch):
    """The drive's marker path keeps its verified retry loop; when every
    uiopen attempt is dropped AND a frida host is available, the fallback
    fires after the loop exhausts (route recorded via on_attempt)."""
    import dokimos.env.guest as guest

    monkeypatch.setattr(guest, "_LAUNCH_VERIFY_TIMEOUT", 0.02)
    monkeypatch.setattr(guest, "_LAUNCH_BACKOFFS", (0.0, 0.0, 0.0, 0.0))
    _no_spawn_settle(monkeypatch)
    ssh = UiopenSsh(ps_outputs=[""])
    device = FakeDevice()
    lines: list[str] = []
    result = launch_app(
        ssh,
        "com.example.fixture",
        device,
        marker="Fixture",
        poll_interval=0.0,
        on_attempt=lines.append,
    )
    assert result == {"route": "frida-spawn"}
    assert ssh.launches == 4, "the uiopen retry loop runs to exhaustion first"
    assert device.spawned == [["com.example.fixture"]]
    assert any("frida spawn" in line for line in lines), "the route swap is recorded"


def test_uiopen_rc_failure_short_circuits_before_spawn():
    """uiopen failing its rc check is today's GuestError — no frida call."""

    class RcFailSsh(UiopenSsh):
        def run(self, cmd, timeout=None):
            if "uiopen --bundleid" in cmd:
                self.launches += 1
                return 1, "", "uiopen: not found"
            return 0, "", ""

    device = FakeDevice()
    with pytest.raises(GuestError) as exc:
        launch_app(RcFailSsh(), "com.example.fixture", device, verify_secs=0.0, poll_interval=0.0)
    assert "uiopen" in str(exc.value) and exc.value.diagnosis
    assert device.spawned == []
