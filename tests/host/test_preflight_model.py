from dokimos.host.preflight import CheckResult, PreflightReport


def test_verdict_ok_when_all_pass():
    report = PreflightReport(
        (
            CheckResult("a", "pass", "fine"),
            CheckResult("b", "pass", "also fine"),
        )
    )
    assert report.verdict == "ok"


def test_verdict_blocked_on_any_fail():
    report = PreflightReport(
        (
            CheckResult("a", "pass", "fine"),
            CheckResult("b", "fail", "SIP enabled", "Disable SIP in Recovery"),
        )
    )
    assert report.verdict == "blocked"


def test_verdict_degraded_on_warn_or_unknown_without_fail():
    report = PreflightReport((CheckResult("a", "warn", "meh"), CheckResult("b", "unknown", "?")))
    assert report.verdict == "degraded"
