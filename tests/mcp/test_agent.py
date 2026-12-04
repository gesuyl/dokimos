from concurrent.futures import ProcessPoolExecutor

import pytest

from dokimos.agent.ledger import AgentLedger
from dokimos.evidence.store import RunStore
from dokimos.mcp import agent


@pytest.fixture(autouse=True)
def _hermetic_ledger(tmp_path, monkeypatch):
    # The production _LEDGER is worktree-rooted (server subprocess); tests
    # repoint it at this test's tmp runs root so the brief's run ids resolve.
    # monkeypatch (not assignment) — production state restores after each test.
    monkeypatch.setattr(agent, "_LEDGER", AgentLedger(tmp_path / "runs"))


def _run_with_artifact(tmp_path):
    store = RunStore(base_dir=tmp_path / "runs")
    created = store.create("fixturev2")
    art = created.artifact("agent/shot.txt")
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text("x")
    return created.root.name, created.root


def test_agent_playbooks_lists_with_budgets_and_prior_outcome(tmp_path):
    rows = agent.agent_playbooks()
    ids = [r["test_id"] for r in rows]
    assert "MASTG-TEST-0301" in ids and len(rows) >= 1
    first = rows[0]
    assert {"title", "goal", "preconditions", "steps", "evidence", "budget"} <= set(first)


def test_record_finding_happy_path_writes_report_section(tmp_path):
    run_id, run_dir = _run_with_artifact(tmp_path)
    (run_dir / "report.md").write_text("# Security Assessment — x\n")
    record = agent.agent_record_finding(
        run_id,
        "MASTG-TEST-0301",
        title="token in UserDefaults",
        severity="medium",
        status="confirmed",
        observed="plutil shows the token",
        evidence_paths=["evidence/agent/shot.txt"],
        reproduction_note="login flow reproduced",
        usage={"reads": 3, "taps": 2, "wall_secs": 10},
    )
    assert record["status"] == "confirmed" and record["report_updated"] is True
    assert "## Agent-executed tests" in (run_dir / "report.md").read_text()


def test_first_pipeline_report_includes_findings_already_on_disk(tmp_path):
    from dokimos.agent.render import write_base_report

    run_id, run_dir = _run_with_artifact(tmp_path)
    record = agent.agent_record_finding(
        run_id,
        "MASTG-TEST-0301",
        title="Early observation",
        severity="low",
        status="needs-manual-review",
        observed="Synthetic observation",
        evidence_paths=["evidence/agent/shot.txt"],
    )
    assert record["report_updated"] is False

    write_base_report(run_dir, "# Security Assessment — x\n")

    report = (run_dir / "report.md").read_text()
    assert report.startswith("# Security Assessment — x\n")
    assert report.count("## Agent-executed tests") == 1
    assert f"**{record['id']}**" in report


def test_record_finding_without_evidence_is_refused(tmp_path):
    run_id, _ = _run_with_artifact(tmp_path)
    result = agent.agent_record_finding(
        run_id,
        "MASTG-TEST-0301",
        title="x",
        severity="low",
        status="needs-manual-review",
        observed="y",
        evidence_paths=[],
    )
    assert "error" in result and "no artifact path" in result["error"]


def test_notes_redact_generic_tokens(tmp_path):
    run_id, run_dir = _run_with_artifact(tmp_path)
    result = agent.agent_notes(run_id, "saw Bearer abcdef1234567890abcdef in a header")
    assert result["ok"]
    assert "Bearer abcdef1234567890abcdef" not in (run_dir / "agent-notes.jsonl").read_text()


def _record_synthetic_finding(run_dir, index):
    agent._LEDGER = AgentLedger(run_dir.parent)
    return agent.agent_record_finding(
        run_dir.name,
        "MASTG-TEST-0301",
        title=f"Observation {index}",
        severity="low",
        status="needs-manual-review",
        observed="Synthetic observation",
        evidence_paths=["evidence/agent/shot.txt"],
    )


def test_report_failure_returns_the_finding_already_saved(tmp_path, monkeypatch):
    from dokimos.agent import render

    run_id, run_dir = _run_with_artifact(tmp_path)
    report = run_dir / "report.md"
    report.write_text("# Security Assessment — x\n")

    def fail_write(path, text):
        raise PermissionError("synthetic report write failure")

    monkeypatch.setattr(render, "atomic_write_text", fail_write)

    result = _record_synthetic_finding(run_dir, 0)

    assert result["report_updated"] is False
    assert "PermissionError" in result["report_diagnosis"]
    assert result["id"] == AgentLedger(run_dir.parent).findings(run_id)[0]["id"]
    assert report.read_text() == "# Security Assessment — x\n"


def test_concurrent_findings_all_reach_ledger_and_report(tmp_path):
    run_id, run_dir = _run_with_artifact(tmp_path)
    (run_dir / "report.md").write_text("# Security Assessment — x\n")
    count = 20

    with ProcessPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(_record_synthetic_finding, [run_dir] * count, range(count)))

    ids = {f"agent-MASTG-TEST-0301-{seq}" for seq in range(1, count + 1)}
    assert {result["id"] for result in results} == ids
    assert all(result["report_updated"] for result in results)
    findings = AgentLedger(run_dir.parent).findings(run_id)
    assert len(findings) == count
    assert {record["id"] for record in findings} == ids
    report = (run_dir / "report.md").read_text()
    assert report.startswith("# Security Assessment — x\n")
    assert report.count("## Agent-executed tests") == 1
    assert all(f"**{record_id}**" in report for record_id in ids)
