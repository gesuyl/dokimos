import pytest

from dokimos.agent.ledger import AgentLedger, LedgerError
from dokimos.evidence.store import RunStore


@pytest.fixture()
def root_run(tmp_path):
    store = RunStore(base_dir=tmp_path / "runs")
    created = store.create("fixturev2")
    art = created.artifact("agent/shot.txt")
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text("evidence bytes")
    return tmp_path / "runs", created.root.name, created.root


def _record(ledger, run_id, **kw):
    base = dict(
        playbook_id="MASTG-TEST-0301",
        title="token in UserDefaults",
        severity="medium",
        status="confirmed",
        observed="defaults read shows v2.session-token after login",
        evidence_paths=["evidence/agent/shot.txt"],
        reproduction_note="vm_type credentials, toggle remember-me, tap Login, "
        "plutil -p shows the live token",
    )
    base.update(kw)
    return ledger.record_finding(run_id, base.pop("playbook_id"), **base)


def test_no_artifact_no_finding(root_run):
    root, run_id, _ = root_run
    with pytest.raises(LedgerError, match="no artifact path"):
        _record(AgentLedger(root), run_id, evidence_paths=[])


def test_evidence_must_exist_inside_the_run(root_run, tmp_path):
    root, run_id, _ = root_run
    outside = tmp_path / "outside.txt"
    outside.write_text("x")
    ledger = AgentLedger(root)
    with pytest.raises(LedgerError, match="does not exist"):
        _record(ledger, run_id, evidence_paths=["evidence/agent/missing.txt"])
    with pytest.raises(LedgerError, match="outside the run dir"):
        _record(ledger, run_id, evidence_paths=[str(outside)])


def test_run_path_must_stay_inside_the_configured_store(root_run, tmp_path):
    root, _, _ = root_run
    outside = tmp_path / "outside"
    (outside / "evidence" / "agent").mkdir(parents=True)
    (outside / "evidence" / "agent" / "shot.txt").write_text("synthetic evidence")

    with pytest.raises(LedgerError, match="no run"):
        _record(AgentLedger(root), "../outside")

    assert not (outside / "agent-findings.json").exists()


def test_confirmed_without_reproduction_note_downgrades_visibly(root_run):
    root, run_id, _ = root_run
    record = _record(AgentLedger(root), run_id, reproduction_note="  ")
    assert record["status"] == "needs-manual-review"
    assert "downgraded" in record["reproduction_note"]
    assert record["outcome"] == "attempted"


def test_confirmed_with_note_and_evidence_stands(root_run):
    root, run_id, _ = root_run
    record = _record(AgentLedger(root), run_id)
    assert record["status"] == "confirmed" and record["outcome"] == "confirmed"
    assert record["check"] == "agent" and record["id"] == "agent-MASTG-TEST-0301-1"
    assert record["evidence"] == ["evidence/agent/shot.txt"]


def test_budget_exhausted_outcome_derived_not_claimed(root_run):
    root, run_id, _ = root_run
    record = _record(AgentLedger(root), run_id, usage={"reads": 10_000, "taps": 1, "wall_secs": 1})
    assert record["outcome"] == "budget-exhausted"


def test_bad_playbook_severity_status_run_are_loud(root_run):
    root, run_id, _ = root_run
    ledger = AgentLedger(root)
    with pytest.raises(LedgerError, match="no playbook"):
        _record(ledger, run_id, playbook_id="MASTG-TEST-9999")
    with pytest.raises(LedgerError, match="severity"):
        _record(ledger, run_id, severity="catastrophic")
    with pytest.raises(LedgerError, match="no run"):
        _record(ledger, "assess-nope-0000")


def test_notes_redact_and_append(root_run):
    root, run_id, run_dir = root_run
    ledger = AgentLedger(root)
    ledger.record_note(run_id, "checked tabs; saw Bearer abcdef1234567890abcdef")
    line = (run_dir / "agent-notes.jsonl").read_text().strip().splitlines()[-1]
    assert "Bearer abcdef1234567890abcdef" not in line
    assert "<redacted:" in line
    ledger.record_note(run_id, "second")
    assert len((run_dir / "agent-notes.jsonl").read_text().strip().splitlines()) == 2
