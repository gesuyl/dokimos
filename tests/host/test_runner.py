from dokimos.host.runner import LocalCommandRunner


def test_local_runner_captures_stdout_rc_and_stderr():
    runner = LocalCommandRunner()
    ok = runner.run(["echo", "hi"])
    assert ok.returncode == 0 and ok.stdout.strip() == "hi"
    bad = runner.run(["sh", "-c", "echo oops >&2; exit 3"])
    assert bad.returncode == 3 and bad.stderr.strip() == "oops"


def test_local_runner_timeout_raises_timeouterror():
    import pytest

    runner = LocalCommandRunner()
    with pytest.raises(TimeoutError):
        runner.run(["sleep", "5"], timeout=0.2)
