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


def test_render_text_names_every_check_and_the_verdict():
    text = render_text(_report(), colour=False)
    assert "blocked" in text
    assert "arch" in text and "OK" in text
    assert "sip" in text and "FAIL" in text
    assert "amfidont" in text and "not running" in text
    assert "csrutil disable" in text  # remediation shown for failures


def test_render_text_colour_swaps_words_for_glyphs():
    text = render_text(_report(), colour=True)
    assert "✓" in text and "✗" in text and "?" in text
    assert "\033[32m" in text and "\033[31m" in text  # coloured status cells
    assert "OK" not in text  # the pass word is replaced by the glyph


def test_render_json_roundtrips():
    import json

    data = json.loads(render_json(_report()))
    assert data["verdict"] == "blocked"
    assert len(data["results"]) == 3
    assert data["results"][1]["status"] == "fail"
