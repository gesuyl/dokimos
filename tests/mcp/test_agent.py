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
