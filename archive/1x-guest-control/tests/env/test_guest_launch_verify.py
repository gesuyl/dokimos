"""Marker-less launch verification."""

from dokimos.env.guest import launch_app


class Ssh:
    def __init__(self, lines: str):
        self._lines = lines
        self.cmds: list[str] = []

    def run(self, cmd, timeout=None):
        self.cmds.append(cmd)
        if "ps ax" in cmd:
            return 0, self._lines, ""
        return 0, "", ""


class Frontmost:
    """frontmost() -> identifier or None; flaky=True raises once first."""

    def __init__(self, identifier, flaky=False):
        self.identifier = identifier
        self.flaky = flaky
        self.calls = 0
        self.spawned: list[list[str]] = []

    def frontmost(self):
        self.calls += 1
        if self.flaky and self.calls == 1:
            raise RuntimeError("transport flake")
        if not self.identifier:
            return None
        return type("F", (), {"identifier": self.identifier})()

    def spawn(self, programs):
        self.spawned.append(list(programs))
        return 7

    def resume(self, pid):
        return None


V2_LINE = (
    " 427  ??  Ss  0:00.01 /var/containers/Bundle/Application/E7DB/"
    "VulnFixtureV2.app/VulnFixtureV2\n"
)


def test_frontmost_match_returns_uiopen_without_spawn():
    ssh, host = Ssh(""), Frontmost("com.dokimos.fixturev2")
    out = launch_app(ssh, "com.dokimos.fixturev2", host, verify_secs=0.0)
    assert out == {"route": "uiopen", "verified_by": "frontmost"}
    assert host.spawned == []


def test_ps_tail_match_when_frontmost_flakes():
    ssh, host = Ssh(V2_LINE), Frontmost(None, flaky=True)
    out = launch_app(ssh, "com.dokimos.fixturev2", host, verify_secs=0.0)
    assert out == {"route": "uiopen", "verified_by": "ps-tail"}
    assert host.spawned == []


def test_never_matching_falls_back_to_one_spawn(monkeypatch):
    """Neither signal verifies (frontmost None, ps empty) ⇒ the frida-spawn
    fallback fires EXACTLY ONCE — no double launch. (The spawn-also-fails
    both-routes diagnosis is covered in test_launch_fallback.py.) The spawn
    rider's STAT read is unreadable against this fake (empty ps output) —
    no verdict, the route stands; its verified arms live in
    test_launch_fallback.py."""
    import dokimos.env.guest as guest

    monkeypatch.setattr(guest, "SPAWN_STOP_SETTLE", 0.0)
    ssh, host = Ssh(""), Frontmost(None)
    out = launch_app(ssh, "com.dokimos.fixturev2", host, verify_secs=0.0)
    assert out == {"route": "frida-spawn"}
    assert host.spawned == [["com.dokimos.fixturev2"]]
