import subprocess
import time

import pytest

from dokimos.net import process as proc_mod
from dokimos.net.process import AdoptedMitm, ensure_mitm, local_identity

# The real post-spawn wait, captured before the autouse stub below replaces the
# module attribute; the direct tests exercise this one.
_REAL_WAIT_CONTROL_READY = proc_mod._wait_control_ready


@pytest.fixture(autouse=True)
def _skip_post_spawn_control_wait(monkeypatch):
    """These tests choose adopt-vs-respawn. The post-spawn /health wait (a real
    mitmdump's control server binding after launch) is covered by its own tests
    and by the end-to-end fixture run."""
    monkeypatch.setattr(proc_mod, "_wait_control_ready", lambda *a, **k: None)


class FakeCtl:
    """Fake control API. `flows_mode` shapes the adopt-liveness probe:

    "ok"    — a healthy addon answers /flows with a JSON list (empty is fine);
    "raise" — the endpoint errors outright (zombie, erroring shape);
    "hang"  — the connection is accepted, then silence — only the probe's
              hard deadline cuts it (zombie, hanging shape).
    A stale proxy answered
    /health with a matching addon identity while its flow store recorded
    nothing — /health alone must never again gate adoption."""

    def __init__(self, healthy: bool, identity: str | None, flows_mode: str = "ok"):
        self._healthy, self._identity, self._flows_mode = healthy, identity, flows_mode

    def health(self):
        if not self._healthy:
            raise OSError("down")
        return {"status": "ok", "identity": self._identity}

    def flows(self, host=None, limit=200):
        if self._flows_mode == "raise":
            raise OSError("flows endpoint dead")
        if self._flows_mode == "hang":
            time.sleep(30)  # daemon thread; the probe deadline cuts it long before
        return []


def test_healthy_matching_identity_is_adopted(tmp_path, monkeypatch):
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: FakeCtl(True, local_identity()))
    spawned = []
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: spawned.append(1))
    # pgrep/ps seams: one verified mitmdump (222) plus an innocent bystander
    # (111) — the adopted pid must resolve through the verification machinery.
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [111, 222])
    _fake_ps(
        monkeypatch,
        {
            111: ("grep", "grep mitmdump dokimos/net/addon_script.py"),
            222: (
                "/wt/.venv/bin/python",
                f"/wt/.venv/bin/python /wt/.venv/bin/mitmdump -s {proc_mod.ADDON} "
                "--listen-port 8080",
            ),
        },
    )
    confdir = tmp_path / "mitm"
    result = ensure_mitm(tmp_path / "m.log", 8080, 8797, confdir)
    assert result == (AdoptedMitm(pid=222), "adopted") and spawned == []
    assert not confdir.exists()


def test_ensure_mitm_requires_confdir(tmp_path, monkeypatch):
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: FakeCtl(False, None))
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    with pytest.raises(TypeError):
        ensure_mitm(tmp_path / "m.log", 8080, 8797)  # the old 3-arg call


def test_zombie_with_matching_identity_is_killed_and_respawned(tmp_path, monkeypatch):
    """Reject the matching proxy when its flow store raises an error."""
    monkeypatch.setattr(
        proc_mod, "_controller_for", lambda port: FakeCtl(True, local_identity(), "raise")
    )
    killed = []
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: killed.append("killed") or 0)
    monkeypatch.setattr(proc_mod, "_wait_port_free", lambda port: None)
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    proc, mode = ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm")
    assert mode == "respawned-stale" and killed == ["killed"] and proc is fake_proc


def test_zombie_hanging_flows_is_cut_by_the_deadline_and_respawned(tmp_path, monkeypatch):
    """The HANGING shape of the same zombie: /flows accepts the connection
    then never answers (dead store thread holding the lock). The probe's hard
    deadline — the _probe_health thread pattern — must cut it and the
    instance must be treated as stale, never adopted."""
    monkeypatch.setattr(
        proc_mod, "_controller_for", lambda port: FakeCtl(True, local_identity(), "hang")
    )
    killed = []
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: killed.append("killed") or 0)
    monkeypatch.setattr(proc_mod, "_wait_port_free", lambda port: None)
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    proc, mode = ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm", probe_timeout=0.3)
    assert mode == "respawned-stale" and killed == ["killed"] and proc is fake_proc


def test_stale_identity_is_killed_and_respawned(tmp_path, monkeypatch):
    killed = []
    monkeypatch.setattr(
        proc_mod, "_controller_for", lambda port: FakeCtl(True, "00000000oldaddon0")
    )
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: killed.append("killed") or 0)
    monkeypatch.setattr(proc_mod, "_wait_port_free", lambda port: None)
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    proc, mode = ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm")
    assert mode == "respawned-stale" and killed == ["killed"] and proc is fake_proc


def test_dead_port_spawns(tmp_path, monkeypatch):
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: FakeCtl(False, None))
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    proc, mode = ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm")
    assert mode == "spawned" and proc is fake_proc


def test_missing_identity_respawns_only_when_mitmdump_exists(tmp_path, monkeypatch):
    """Unknown lineage (pre-identity addon, or a fake controller with no
    identity field): respawn when we can actually replace the instance, adopt
    when mitmdump is gone and killing would leave no proxy at all."""
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: FakeCtl(True, None))
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: 0)
    monkeypatch.setattr(proc_mod, "_wait_port_free", lambda port: True)
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)

    monkeypatch.setattr(proc_mod, "_mitmdump_available", lambda: True)
    assert ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm")[1] == "respawned-stale"

    monkeypatch.setattr(proc_mod, "_mitmdump_available", lambda: False)
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [])  # unattributable adoptee
    assert ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm") == (
        AdoptedMitm(pid=None),
        "adopted",
    )


# comm -> full command line, as `ps -p <pid> -o comm=` / `-o command=` report
# them. The stale-kill matcher must accept BOTH real mitmdump shapes — the
# true binary and the venv/homebrew entry point, where macOS reports the
# interpreter as the executable and the launcher as the next token.
PROCESSES = {
    111: ("grep", "grep mitmdump dokimos/net/addon_script.py"),
    112: ("rg", "rg -n mitmdump.*addon_script.py dokimos/"),
    222: (
        "/wt/.venv/bin/python",
        "/wt/.venv/bin/python /wt/.venv/bin/mitmdump -s "
        "/wt/dokimos/net/addon_script.py --listen-port 8080",
    ),
    223: ("mitmdump", "mitmdump -s dokimos/net/addon_script.py --listen-port 8080"),
    333: ("mitmdump", "mitmdump -s /other/project/my_addon_script.py"),
}


def _fake_ps(monkeypatch, table):
    def fake_ps(pid, field):
        entry = table.get(pid)
        if entry is None:
            return ""
        return entry[0] if field == "comm=" else entry[1]

    monkeypatch.setattr(proc_mod, "_ps", fake_ps)


def test_is_our_mitmdump_classifies_real_shapes_precisely(monkeypatch):
    _fake_ps(monkeypatch, PROCESSES)
    # real stale instances of OUR addon, both shapes:
    assert proc_mod._is_our_mitmdump(222) is True  # venv entry point (cross-worktree path)
    assert proc_mod._is_our_mitmdump(223) is True  # true binary
    # innocent bystanders that merely MENTION the pattern:
    assert proc_mod._is_our_mitmdump(111) is False  # grep
    assert proc_mod._is_our_mitmdump(112) is False  # rg
    # a mitmdump of somebody else's similarly named addon:
    assert proc_mod._is_our_mitmdump(333) is False  # my_addon_script.py
    assert proc_mod._is_our_mitmdump(999) is False  # pid vanished mid-scan


def test_kill_stale_signals_only_verified_mitmdump_pids(monkeypatch):
    """pgrep -f matches the full command line of every process, so candidates
    must be verified before any signal: a developer's grep/rg over the net
    tree survives, only our mitmdump instances are TERMed."""
    import signal as signal_mod

    signalled = []
    dead = set()

    def fake_signal(pid, sig):
        signalled.append((pid, sig))
        dead.add(pid)  # TERM works: the process dies for later polls

    monkeypatch.setattr(
        proc_mod, "_pgrep_stale", lambda: [pid for pid in PROCESSES if pid not in dead]
    )
    _fake_ps(monkeypatch, PROCESSES)
    monkeypatch.setattr(proc_mod, "_signal", fake_signal)

    result = proc_mod._kill_stale()
    assert result == 0, "everything died under TERM — no KILL escalation"
    assert signalled == [(222, signal_mod.SIGTERM), (223, signal_mod.SIGTERM)]
    assert 111 not in dead and 112 not in dead and 333 not in dead


def test_kill_stale_escalates_to_sigkill_after_grace(monkeypatch):
    import signal as signal_mod

    stubborn = {"pid": 222}
    signalled = []

    def fake_signal(pid, sig):
        signalled.append((pid, sig))
        if sig == signal_mod.SIGKILL:
            stubborn["pid"] = None

    monkeypatch.setattr(
        proc_mod,
        "_pgrep_stale",
        lambda: [222] if stubborn["pid"] is not None else [],
    )
    _fake_ps(monkeypatch, PROCESSES)
    monkeypatch.setattr(proc_mod, "_signal", fake_signal)
    monkeypatch.setattr(proc_mod, "_KILL_GRACE_SECONDS", 0.3)

    assert proc_mod._kill_stale() == 1, "a TERM survivor forces KILL escalation"
    assert signalled == [(222, signal_mod.SIGTERM), (222, signal_mod.SIGKILL)]


def test_kill_stale_no_targets_is_clean_zero(monkeypatch):
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [])
    signalled = []
    monkeypatch.setattr(proc_mod, "_signal", lambda pid, sig: signalled.append((pid, sig)))
    assert proc_mod._kill_stale() == 0
    assert signalled == []


def test_wait_control_ready_returns_when_healthy(monkeypatch):
    monkeypatch.setattr(proc_mod, "_probe_health", lambda *a, **k: {"status": "ok"})
    _REAL_WAIT_CONTROL_READY(proc_mod._controller_for(8797), timeout=5.0)


def test_wait_control_ready_raises_when_never_healthy(monkeypatch):
    """A spawned mitmdump whose control API never answers must fail loudly, not
    hand the drive a bare connection refused."""
    monkeypatch.setattr(proc_mod, "_probe_health", lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="did not come up"):
        _REAL_WAIT_CONTROL_READY(proc_mod._controller_for(8797), timeout=0.3)


# A mitmdump whose addon lives in a checkout that has since been deleted (a
# retired worktree): the venv and script paths no longer exist on disk.
ORPHAN = (
    "/gone/.venv/bin/python",
    "/gone/.venv/bin/python /gone/.venv/bin/mitmdump -s "
    "/gone/dokimos/net/addon_script.py --listen-port 8080",
)


def test_orphan_from_a_deleted_checkout_is_respawned_not_adopted(tmp_path, monkeypatch):
    """A proxy left behind by a retired worktree answers /health (matching
    identity) and /flows, but its addon file is gone, so it can no longer be
    trusted to record new flows. Refuse to adopt; kill and respawn."""
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: FakeCtl(True, local_identity()))
    killed = []
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: killed.append("killed") or 0)
    monkeypatch.setattr(proc_mod, "_wait_port_free", lambda port: None)
    fake_proc = subprocess.Popen(["true"])
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: fake_proc)
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [222])
    _fake_ps(monkeypatch, {222: ORPHAN})
    proc, mode = ensure_mitm(tmp_path / "m.log", 8080, 8797, tmp_path / "mitm")
    assert mode == "respawned-stale" and killed == ["killed"] and proc is fake_proc


def test_launch_context_alive_flags_only_a_missing_absolute_addon(monkeypatch):
    _fake_ps(
        monkeypatch,
        {
            1: ("python", "python mitmdump -s /gone/dokimos/net/addon_script.py"),
            2: ("python", f"python mitmdump -s {proc_mod.ADDON}"),
            3: ("python", "python mitmdump -s addon_script.py"),  # bare name: OS resolves it
            4: ("python", "python mitmdump --listen-port 8080"),  # no -s at all
            5: ("python", "python mitmdump --scripts /gone/addon_script.py"),  # long form
        },
    )
    assert proc_mod._launch_context_alive(1) is False  # deleted checkout
    assert proc_mod._launch_context_alive(2) is True  # live addon on disk
    assert proc_mod._launch_context_alive(3) is True  # relative name never a misread
    assert proc_mod._launch_context_alive(4) is False  # unparseable argv
    assert proc_mod._launch_context_alive(5) is False  # --scripts long form


def test_stop_mitm_targets_verified_pids_and_reports_them(monkeypatch):
    monkeypatch.setattr(proc_mod, "_stale_targets", lambda: [222])
    called = []
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: called.append(1) or 0)
    assert proc_mod.stop_mitm() == [222]
    assert called == [1]


def test_stop_mitm_is_a_clean_noop_without_targets(monkeypatch):
    monkeypatch.setattr(proc_mod, "_stale_targets", lambda: [])
    called = []
    monkeypatch.setattr(proc_mod, "_kill_stale", lambda: called.append(1) or 0)
    assert proc_mod.stop_mitm() == []
    assert called == []
