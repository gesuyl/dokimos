import json
from pathlib import Path

import pytest

from dokimos.evidence.store import EnvironmentManifest
from dokimos.report.model import CheckOutcome, Finding
from dokimos.report.render import render_findings_json, render_report_md


def _outcomes() -> list[CheckOutcome]:
    finding = Finding(
        id="secrets-1",
        check="hardcoded-secrets",
        title="Hardcoded secret candidate",
        masvs_refs=("MASVS-CRYPTO-1",),
        severity="high",
        status="confirmed",
        evidence=(Path("evidence/secrets/hits.json"),),
        notes="offset 0x1234",
        preview="DOKIMOS_FX…<redacted:abc123def456>",
    )
    return [
        CheckOutcome("hardcoded-secrets", "scan", ("MASVS-CRYPTO-1",), "ok", None, (finding,)),
        CheckOutcome(
            "keychain-protection",
            "dump",
            ("MASVS-STORAGE-2",),
            "skipped",
            "missing capabilities: ['frida']",
            (),
        ),
    ]


def _manifest() -> EnvironmentManifest:
    return EnvironmentManifest(
        created="2026-08-31T00:00:00",
        dokimos_version="0.1.0",
        vm_name="assess-x",
        ios_version="26.1",
        variant="jb",
    )


def test_markdown_has_all_sections():
    md = render_report_md(_outcomes(), _manifest(), "VulnFixture")
    for section in (
        "# Security Assessment",
        "## Environment",
        "## Summary",
        "## Findings",
        "MASVS-CRYPTO-1",
        "## Skipped / errored checks",
        "missing capabilities",
        "## Known limitations",
    ):
        assert section in md, md[:500]


def test_markdown_counts_severities():
    md = render_report_md(_outcomes(), _manifest(), "VulnFixture")
    assert "confirmed: 1" in md and "high: 1" in md


def test_json_roundtrips_outcomes():
    import json

    data = json.loads(render_findings_json(_outcomes(), _manifest()))
    assert data["manifest"]["dokimos_version"] == "0.1.0"
    assert data["checks"][0]["findings"][0]["severity"] == "high"
    assert data["checks"][1]["status"] == "skipped"
    # evidence paths serialize as POSIX strings relative to the run dir
    assert data["checks"][0]["findings"][0]["evidence"] == ["evidence/secrets/hits.json"]


def test_finding_block_has_no_stray_blank_when_preview_empty():
    """Audit P3-1/P3-2: an empty preview must not leave a stray blank line
    inside the finding block, and non-ok outcomes render under the
    Skipped / errored heading (not a heading that says only 'Skipped')."""
    finding = Finding(
        id="plist-ats-1",
        check="plist-audit",
        title="ATS exception",
        masvs_refs=("MASVS-PLATFORM-1",),
        severity="medium",
        status="confirmed",
        evidence=(Path("evidence/plist/inventory.json"),),
        notes="NSExceptionDomains",
        preview="",
    )
    outcome = CheckOutcome("plist-audit", "audit", ("MASVS-PLATFORM-1",), "ok", None, (finding,))
    md = render_report_md([outcome], _manifest(), "App")
    block = md.split("### ")[1].split("##")[0]
    assert "- notes:" in block
    assert "- preview:" not in block
    assert "\n\n\n" not in block
    assert "## Skipped / errored checks" in md


def test_markdown_and_json_carry_mastg_refs():
    finding = Finding(
        id="s1",
        check="secrets",
        title="t",
        masvs_refs=("MASVS-CRYPTO-1",),
        mastg_refs=("MASTG-TEST-0213",),
        severity="high",
        status="confirmed",
        evidence=(),
        notes="n",
        preview="",
    )
    outcomes = [
        CheckOutcome(
            "hardcoded-secrets",
            "scan",
            ("MASVS-CRYPTO-1",),
            "ok",
            None,
            (finding,),
            ("MASTG-TEST-0213",),
        )
    ]
    md = render_report_md(outcomes, _manifest(), "App")
    assert "MASTG-TEST-0213" in md
    data = json.loads(render_findings_json(outcomes, _manifest()))
    assert data["checks"][0]["mastg_refs"] == ["MASTG-TEST-0213"]
    assert data["checks"][0]["findings"][0]["mastg_refs"] == ["MASTG-TEST-0213"]


def test_markdown_renders_mastg_coverage_section():
    md = render_report_md(_outcomes(), _manifest(), "App")
    assert "## MASTG coverage" in md
    assert "### MASVS-" in md  # per-category tables from the real committed pin
    assert "### Totals" in md
    # the section sits after Findings, before the skipped section
    assert (
        md.index("## Findings")
        < md.index("## MASTG coverage")
        < md.index("## Skipped / errored checks")
    )


def test_coverage_integrity_error_propagates_out_of_render(monkeypatch):
    import dokimos.mastg.matrix as matrix_mod
    from dokimos.mastg.matrix import CoverageIntegrityError

    def boom() -> str:
        raise CoverageIntegrityError("registry/overlay disagree")

    monkeypatch.setattr(matrix_mod, "coverage_md_from_registry", boom)
    with pytest.raises(CoverageIntegrityError):
        render_report_md(_outcomes(), _manifest(), "App")
