import json
import threading
import time
from pathlib import Path

import pytest

from dokimos.mcp import tools
from dokimos.pipeline.run import RunOutcome
from tests.pipeline.test_run_static import make_fixture_like_ipa


@pytest.fixture()
def hermetic(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    return tmp_path


def test_run_static_reports_checks_and_paths(hermetic):
    ipa = make_fixture_like_ipa(hermetic)
    result = tools.run_static(ipa)
    assert result["run_id"]
    assert Path(result["findings_path"]).is_file()
    names = {c["check"] for c in result["checks"]}
    assert "hardcoded-secrets" in names and "source-scan" in names


def test_list_findings_redacts_planted_secret(hermetic):
    ipa = make_fixture_like_ipa(hermetic)
    result = tools.run_static(ipa)
    run_id = result["run_id"]
    blob = json.dumps(tools.list_findings(run_id))
    assert "DOKIMOS_FX_API_2f8d1c64b09a" not in blob
    finding = tools.get_finding(run_id, "plist-ats-domain-1")
    assert finding.get("status") == "confirmed" or "error" in finding
    # deterministic happy path for this fixture: the planted secret is
    # entropy-tier, so it lands in the single aggregated finding — redacted
    # through get_finding exactly as through list_findings.
    secret_finding = tools.get_finding(run_id, "secrets-entropy")
    assert secret_finding["status"] == "needs-manual-review"
    assert "DOKIMOS_FX_API_2f8d1c64b09a" not in json.dumps(secret_finding)


def test_get_finding_missing_is_error_not_raise(hermetic):
    ipa = make_fixture_like_ipa(hermetic)
    run_id = tools.run_static(ipa)["run_id"]
    assert "error" in tools.get_finding(run_id, "no-such-finding")


def test_full_run_refuses_concurrent_and_reports_incomplete_results(hermetic, monkeypatch):
    ipa = hermetic / "fixture.ipa"
    release = threading.Event()
    outcome = RunOutcome(
        run_dir=hermetic / "runs" / "assess-fixture",
        manifest_path=hermetic / "manifest.json",
        report_path=hermetic / "report.md",
        findings_path=hermetic / "findings.json",
        vm_name="assess-fixture",
        incomplete_reasons=("plist-audit errored",),
    )

    def run(*args, **kwargs):
        assert release.wait(5)
        return outcome

    monkeypatch.setattr(tools, "_REGISTRY", tools.RunRegistry())
    monkeypatch.setattr(tools, "run_assessment", run)
    started = tools.start_full_run(ipa)
    try:
        second = tools.start_full_run(ipa)
        assert second.get("active_run_id") == started["run_id"]
        assert tools.run_status(started["run_id"])["status"] == "running"
    finally:
        release.set()
    for _ in range(200):
        status = tools.run_status(started["run_id"])
        if status["status"] != "running":
            break
        time.sleep(0.05)
    assert status["status"] == "complete"
    assert status["report_path"] == str(outcome.report_path)
    assert status["incomplete_reasons"] == ["plist-audit errored"]


def test_run_static_error_string_is_redacted(hermetic, monkeypatch):
    """The RunAborted catch quotes guest output (uiopen stderr, route output)
    in its error string — it must pass redact() like every other response."""
    from dokimos.evidence.redact import fingerprint
    from dokimos.pipeline.run import RunAborted

    hex_canary = "9f3c7a1e5d0b8426f1a9c3e7b5d20f486a1b3c7d"  # \b[A-Fa-f0-9]{32,}\b

    def boom(ipa, cfg, **kwargs):
        raise RunAborted(f"install aborted: {hex_canary}", diagnosis=f"uiopen stderr: {hex_canary}")

    monkeypatch.setattr(tools, "run_assessment", boom)
    result = tools.run_static(Path("fake.ipa"))
    assert hex_canary not in result["error"]
    assert f"<redacted:{fingerprint(hex_canary)}>" in result["error"]


def test_run_status_error_string_is_redacted(hermetic, monkeypatch):
    """The registry surfaces worker exception text via run_status — same gate."""
    from dokimos.evidence.redact import fingerprint

    hex_canary = "c71e3b9d5f0a2846e9c1b7d3f5a0942861c3e7b0"  # \b[A-Fa-f0-9]{32,}\b

    def boom(ipa, cfg, **kwargs):
        raise RuntimeError(f"route output leaked: {hex_canary}")

    monkeypatch.setattr(tools, "run_assessment", boom)
    started = tools.start_full_run(Path("fake.ipa"))
    status = {"status": "running"}
    for _ in range(200):
        status = tools.run_status(started["run_id"])
        if status["status"] != "running":
            break
        time.sleep(0.05)
    assert status["status"] == "failed"
    assert hex_canary not in status["error"]
    assert f"<redacted:{fingerprint(hex_canary)}>" in status["error"]


def test_coverage_summary_totals():
    summary = tools.coverage_summary()
    from dokimos.checks.registry import CHECKS
    from dokimos.mastg.catalog import PINNED_TEST_COUNT
    from dokimos.mastg.matrix import load_overlay, registry_refs

    configured = set(registry_refs(CHECKS))
    partial = configured & set(load_overlay().partials)
    assert summary["partial"] == len(partial)
    assert summary["mapped"] == len(configured - partial)
    assert summary["total"] == PINNED_TEST_COUNT
    assert "automated" not in summary


def test_redaction_gate_replaces_canaries_in_exposed_fields(hermetic):
    """Pins the TOOL-LAYER redaction gate, not the check layer: a synthetic
    findings.json embeds canaries a generic redact() pattern catches directly
    in an exposed field (notes). The planted-secret test alone cannot fail
    here — its token never reaches an exposed field and matches no generic
    pattern, so it would pass even with the gate deleted."""
    from dokimos.evidence.redact import fingerprint

    hex_canary = "a3f9c2e81b7d4605f8ea1c3b9d26740e5cab981f"  # \b[A-Fa-f0-9]{32,}\b
    bearer_canary = "Bearer abcdefghijklmnop"  # Bearer\s+[A-Za-z0-9._\-]{8,}
    notes = f"leak {hex_canary} {bearer_canary}"
    run_dir = hermetic / "runs" / "assess-canary-20260902-000000"
    run_dir.mkdir(parents=True)
    (run_dir / "findings.json").write_text(
        json.dumps(
            {
                "checks": [
                    {
                        "check": "canary-check",
                        "status": "ok",
                        "findings": [
                            {
                                "id": "canary-1",
                                "check": "canary-check",
                                "title": "synthetic leak",
                                "severity": "low",
                                "status": "confirmed",
                                "masvs_refs": [],
                                "mastg_refs": [],
                                "notes": notes,
                            }
                        ],
                    }
                ]
            }
        )
    )
    run_id = run_dir.name

    row = tools.list_findings(run_id)[0]
    detail = tools.get_finding(run_id, "canary-1")
    for field in (row["notes"], detail["notes"]):
        assert hex_canary not in field
        assert bearer_canary not in field
        assert f"<redacted:{fingerprint(hex_canary)}>" in field
        assert f"<redacted:{fingerprint(bearer_canary)}>" in field
    blob = json.dumps(tools.list_findings(run_id)) + json.dumps(
        tools.get_finding(run_id, "canary-1")
    )
    assert hex_canary not in blob and bearer_canary not in blob


def test_list_runs_sorts_by_creation_stamp_and_numeric_suffix(hermetic):
    runs = hermetic / "runs"
    names = (
        "assess-zeta-20261202-120000",
        "assess-alpha-20261202-120001-9",
        "assess-alpha-20261202-120001-10",
    )
    for name in names:
        (runs / name).mkdir(parents=True)
    (runs / "assess-unrelated-file").touch()

    assert [row["run_id"] for row in tools.list_runs()] == [names[2], names[1], names[0]]
