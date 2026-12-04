import json
from pathlib import Path

from dokimos.agent.render import SECTION, agent_section_md, append_agent_section


def _run(tmp_path: Path, records: list[dict], report: bool = True) -> Path:
    run = tmp_path / "assess-x"
    run.mkdir()
    if records:
        (run / "agent-findings.json").write_text(json.dumps(records))
    if report:
        (run / "report.md").write_text("# Security Assessment — x\n\n## Summary\n\n- checks: 1\n")
    return run


def test_section_renders_per_playbook_findings_and_budget(tmp_path):
    run = _run(
        tmp_path,
        records=[
            {
                "id": "agent-MASTG-TEST-0301-1",
                "playbook_id": "MASTG-TEST-0301",
                "check": "agent",
                "title": "token in UserDefaults",
                "severity": "medium",
                "status": "confirmed",
                "observed": "plutil shows the live token",
                "evidence": ["evidence/agent/capture-prefs.txt"],
                "reproduction_note": "login flow reproduced",
                "budget": {"reads": 12, "taps": 4},
                "outcome": "confirmed",
                "recorded_at": "2026-09-03T00:00:00",
            }
        ],
    )
    md = agent_section_md(run)
    assert SECTION in md and "### MASTG-TEST-0301 — confirmed" in md
    assert "evidence/agent/capture-prefs.txt" in md
    assert '"reads": 12' in md


def test_append_replaces_own_section_leaves_pipeline_sections(tmp_path):
    run = _run(tmp_path, records=[], report=True)
    assert append_agent_section(run) is True
    body = (run / "report.md").read_text()
    assert "## Summary" in body and SECTION in body and "none recorded" in body
    assert append_agent_section(run) is True  # idempotent replace
    assert (run / "report.md").read_text().count(SECTION) == 1


def test_append_keeps_pipeline_heading_that_contains_section_text(tmp_path):
    run = _run(tmp_path, records=[])
    report = run / "report.md"
    base = f"# Security Assessment — IPA {SECTION} label\n\n## Summary\n"
    report.write_text(base)

    assert append_agent_section(run) is True
    assert append_agent_section(run) is True

    assert report.read_text().startswith(base)
    assert report.read_text().splitlines().count(SECTION) == 1


def test_append_skips_install_only_runs(tmp_path):
    run = _run(tmp_path, records=[], report=False)
    assert append_agent_section(run) is False


def test_missing_or_empty_budget_renders_as_object(tmp_path):
    record = {
        "id": "test",
        "playbook_id": "test",
        "outcome": "inconclusive",
        "severity": "info",
        "title": "Synthetic",
        "status": "needs-manual-review",
        "observed": "none",
        "evidence": [],
        "reproduction_note": "",
    }
    (tmp_path / "agent-findings.json").write_text(json.dumps([record, {**record, "budget": {}}]))

    assert agent_section_md(tmp_path).count("budget spent: {}") == 2
