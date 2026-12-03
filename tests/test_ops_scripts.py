"""Static gates for host-ops scripts (they need root + a live amfid; the
repo gate covers syntax and the spec's hard structural rules)."""

import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "amfidont_supervisor.sh"


def test_supervisor_script_is_valid_bash():
    result = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_supervisor_script_structural_rules():
    text = SCRIPT.read_text()
    for needle in ("probe_state()", "probe_ok()", "ensure_started()", "wait_delivering()", "137"):
        assert needle in text, needle
    assert "traced()" not in text
    # conservative kills: scoped pgrep by exact binary path, never broad pkill
    assert "pkill" not in text
    assert 'pgrep -f "$AMFIDONT_BIN --spoof-apple"' in text
    # refuses non-root
    assert "id -u" in text


def test_supervisor_probe_requires_a_live_daemon_process():
    text = SCRIPT.read_text()
    assert "daemon_alive()" in text, "a daemon-process precondition exists"
    # daemon_alive gates BOTH health verdicts: the resident check and the loop
    assert "resident_is_healthy() {" in text
    import re

    resident = re.search(r"resident_is_healthy\(\) \{.*?\n\}", text, re.S).group(0)
    assert "daemon_alive" in resident, "the resident 'already healthy' check requires the daemon"
    # and rc=0 of the probe binary may NOT read as approved (only a HELD
    # probe or the daemon's explicit delivery counts)
    assert '[ "$rc" -ne 137 ]' not in text or "daemon_alive" in (
        re.search(r"probe_state\(\) \{.*?\n\}", text, re.S).group(0)
    ), "the rc-based healthy verdict is gated on the daemon being alive"


# Static checks for supervisor process and restart handling.


def _supervisor_fn(name: str) -> str:
    """One supervisor function's full text (the static-contract anchor)."""
    import re

    return re.search(rf"{name}\(\) \{{.*?\n\}}", SCRIPT.read_text(), re.S).group(0)


def test_supervisor_linger_check_gates_the_spawn():
    ensure = _supervisor_fn("ensure_started")
    assert "start_amfidont" in ensure
    assert "if ! kill_amfidont" in ensure, "the spawn is gated on the linger verdict"
    assert ensure.index("if ! kill_amfidont") < ensure.index("start_amfidont"), (
        "the gate sits BEFORE the spawn call"
    )
    assert "continue" in ensure.split("start_amfidont", 1)[0], (
        "a lingering instance holds the spawn (skip the attempt, no spawn-over)"
    )

    kill = _supervisor_fn("kill_amfidont")
    assert "kill -0" in kill, "per-pid confirmation that prior pids actually exited"
    assert "linger" in kill, "a surviving pid is reported by name"
    assert "return 1" in kill, "a linger is a failure verdict the caller gates on"

    # the supervisor's own record: the spawned pid is captured at start and
    # joins the next respawn's confirmation set
    start = _supervisor_fn("start_amfidont")
    assert "$!" in start and "SUPERVISED_PID" in start, "the spawned pid is recorded"
    assert "SUPERVISED_PID" in kill, "the recorded pid is confirmed gone too"


def test_supervisor_conservative_kill_discipline_unchanged():
    text = SCRIPT.read_text()
    kill = _supervisor_fn("kill_amfidont")
    assert "kill $pids 2>/dev/null" in kill, "the TERM line's shape is untouched"
    assert "kill -9 $pids 2>/dev/null" in kill, "the KILL escalation line's shape is untouched"
    assert 'prior="$(amfidont_pids)"' in kill, "the confirmation set is captured pre-kill"
    assert 'pids="$(amfidont_pids)"' in kill, "$pids stays scoped-pgrep-fed"
    for line in kill.splitlines():
        s = line.strip()
        if s.startswith("kill ") and not s.startswith("kill -0"):
            assert "$pids" in s, f"non-scoped kill operand: {s!r}"
    assert "kill $prior" not in kill and "kill $SUPERVISED_PID" not in kill, (
        "only the scoped-pgrep set is ever signalled"
    )
    assert "pkill" not in text and "killall" not in text


def test_supervisor_attach_retry_rebuilds_on_probe_lapse():
    loop = _supervisor_fn("loop")
    assert 'outcome="$(probe_state)" || {' in loop, "the branch is keyed on probe failure"
    assert "ensure_started || log" in loop, "a lapse triggers the rebuild/re-attach path"
    assert loop.index('outcome="$(probe_state)" || {') < loop.index("ensure_started || log"), (
        "the re-attach runs inside the probe-failure branch"
    )
    assert "re-attach" in loop, "the lapse path names its intent"
    assert 'log "probe-lapse ($outcome)' in loop, "the log line carries the observed outcome"


@pytest.mark.parametrize("outcome", ["exact", "missing", "ambiguous", "invalid-path"])
def test_fixture_uses_the_run_printed_by_the_cli(tmp_path, outcome):
    expected = tmp_path / "run from CLI"
    expected.mkdir()
    newer = tmp_path / "unrelated newer run"
    newer.mkdir()
    lines = ["fixture output"]
    if outcome == "exact":
        lines.append(f"run complete: {expected}")
    elif outcome == "ambiguous":
        lines.extend([f"run complete: {expected}", f"run complete: {newer}"])
    elif outcome == "invalid-path":
        lines.append(f"run complete: {tmp_path / 'missing'}")
    helper = SCRIPT.with_name("fixture_run_dir.sh")
    result = subprocess.run(
        ["zsh", "-ec", 'source "$1"; fixture_run_dir', "fixture-test", str(helper)],
        input="\n".join(lines) + "\n",
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    if outcome == "exact":
        assert result.returncode == 0, result.stderr
        assert Path(result.stdout.strip()) == expected.resolve()
    else:
        assert result.returncode != 0
        assert "fixture run directory" in result.stderr
