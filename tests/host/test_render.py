from dokimos.host.preflight import CheckResult, PreflightReport
from dokimos.host.render import render_json, render_text


def _report() -> PreflightReport:
    return PreflightReport(
        (
            CheckResult("arch", "pass", "arm64"),
            CheckResult("sip", "fail", "enabled", "Recovery: csrutil disable"),
            CheckResult("amfidont", "unknown", "not running", "Run vphone start_amfidont script"),
        )
    )


def test_render_text_shows_every_check_and_verdict():
    text = render_text(_report())
    assert "BLOCKED" in text
    assert "arch" in text and "PASS" in text
    assert "sip" in text and "FAIL" in text
    assert "amfidont" in text and "UNKNOWN" in text
    assert "csrutil disable" in text  # remediation shown for failures


def test_render_json_roundtrips():
    import json

    data = json.loads(render_json(_report()))
    assert data["verdict"] == "blocked"
    assert len(data["results"]) == 3
    assert data["results"][1]["status"] == "fail"
