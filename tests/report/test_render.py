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

    def boom() -> None:
        raise CoverageIntegrityError("registry/overlay disagree")

    monkeypatch.setattr(matrix_mod, "load_catalog", boom)
    with pytest.raises(CoverageIntegrityError):
        render_report_md(_outcomes(), _manifest(), "App")


def test_run_coverage_uses_declared_outcomes_in_both_formats(monkeypatch):
    from dokimos.mastg import matrix
    from dokimos.mastg.catalog import MastgCatalog, MastgTest

    mapped, manual = "MASTG-TEST-0001", "MASTG-TEST-0002"
    catalog = MastgCatalog(
        "a" * 40,
        tuple(
            MastgTest(test_id, "Title", "MASVS-STORAGE", ("static",), "", (), "https://example")
            for test_id in (mapped, manual)
        ),
    )
    rows = matrix.build_rows(
        catalog,
        {mapped: ("configured-skipped", "configured-missing", "configured-ran")},
        matrix.Overlay(
            statuses={manual: ("needs-source", "source review")},
            partials={mapped: "manual review remains"},
        ),
    )
    monkeypatch.setattr(matrix, "coverage_from_registry", lambda: (catalog, rows), raising=False)
    outcomes = [
        CheckOutcome("configured-ran", "", (), "ok", None, (), (mapped,)),
        CheckOutcome("configured-skipped", "", (), "skipped", "no capability", (), (mapped,)),
        CheckOutcome("injected", "", (), "errored", "bad | data\nsecond line", (), (mapped,)),
        CheckOutcome("configured-missing", "", (), "ok", None, (), (manual,)),
    ]

    md = render_report_md(outcomes, _manifest(), "App")
    assert "| Run execution |" in md
    mapped_line = next(line for line in md.splitlines() if f"[{mapped}]" in line)
    assert "| partial |" in mapped_line
    assert "configured-ran: ran" in mapped_line
    assert "configured-skipped: skipped (no capability)" in mapped_line
    assert "configured-missing: not-run" in mapped_line
    assert r"injected: errored (bad \| data second line)" in mapped_line
    assert "manual review remains" in mapped_line
    manual_line = next(line for line in md.splitlines() if f"[{manual}]" in line)
    assert "| needs-source |" in manual_line
    assert "configured-missing: ran" in manual_line

    coverage = json.loads(render_findings_json(outcomes, _manifest()))["coverage"]
    assert coverage["source_commit"] == catalog.source_commit
    assert coverage["test_count"] == 2
    reported = {row["id"]: row for row in coverage["tests"]}
    assert reported[mapped]["status"] == "partial"
    assert reported[mapped]["covered_by"] == list(rows[0].covered_by)
    assert reported[mapped]["execution"] == [
        {"check": "configured-missing", "status": "not-run", "reason": None},
        {"check": "configured-ran", "status": "ran", "reason": None},
        {"check": "configured-skipped", "status": "skipped", "reason": "no capability"},
        {"check": "injected", "status": "errored", "reason": "bad | data\nsecond line"},
    ]
    assert reported[manual]["covered_by"] == []
    assert reported[manual]["execution"] == [
        {"check": "configured-missing", "status": "ran", "reason": None},
    ]


def test_renderers_show_supplied_artifact_and_source_scope():
    scope = {
        "binaries": [{"path": "Payload/Sample.app/Sample", "kind": "main"}],
        "info_plists": ["Payload/Sample.app/Info.plist"],
        "skipped_artifacts": [{"path": "Payload/Sample.app/Broken", "reason": "invalid header"}],
        "source": {
            "requested": True,
            "files_scanned": 2,
            "oversize_skipped": 1,
            "unreadable_skipped": 3,
        },
    }

    md = render_report_md([], _manifest(), "App", scope=scope)
    assert "## Assessment scope" in md
    assert "Payload/Sample.app/Sample" in md and "(main)" in md
    assert "Payload/Sample.app/Info.plist" in md
    assert "Payload/Sample.app/Broken" in md and "invalid header" in md
    assert "2 files scanned, 1 oversized, 3 unreadable" in md
    assert json.loads(render_findings_json([], _manifest(), scope=scope))["scope"] == scope
