"""Agent-session MCP tools: playbooks, the finding ledger, the notes log.
Plain functions (server.py wrappers are one line each); the ledger redacts
at write and these return redacted copies — nothing raw leaves."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dokimos.agent.ledger import AgentLedger, LedgerError
from dokimos.agent.playbooks import load_playbooks
from dokimos.agent.render import append_agent_section
from dokimos.evidence.redact import redact

_LEDGER = AgentLedger()


def agent_playbooks(run_id: str | None = None) -> list[dict]:
    prior: dict[str, dict] = {}
    if run_id:
        try:
            for record in _LEDGER.findings(run_id):
                prior[record["playbook_id"]] = record  # append order: latest wins
        except LedgerError:
            prior = {}
    rows: list[dict] = []
    for playbook in load_playbooks():
        row: dict[str, Any] = {
            "test_id": playbook.test_id,
            "title": playbook.title,
            "goal": playbook.goal,
            "preconditions": list(playbook.preconditions),
            "steps": list(playbook.steps),
            "evidence": list(playbook.evidence),
            "budget": {
                "reads": playbook.budget.reads,
                "taps": playbook.budget.taps,
                "wall_secs": playbook.budget.wall_secs,
            },
        }
        if playbook.test_id in prior:
            row["prior_outcome"] = prior[playbook.test_id]["outcome"]
        rows.append(row)
    return rows


def agent_record_finding(
    run_id: str,
    playbook_id: str,
    *,
    title: str,
    severity: str,
    status: str,
    observed: str,
    evidence_paths: list[str],
    reproduction_note: str = "",
    usage: dict[str, Any] | None = None,
) -> dict:
    try:
        record = _LEDGER.record_finding(
            run_id,
            playbook_id,
            title=title,
            severity=severity,
            status=status,
            observed=observed,
            evidence_paths=evidence_paths,
            reproduction_note=reproduction_note,
            usage=usage,
        )
    except LedgerError as exc:
        return {"error": str(exc)}
    updated = append_agent_section(Path(_LEDGER._root) / run_id)  # noqa: SLF001 — same seam as record
    return {
        **{k: redact(v) if isinstance(v, str) else v for k, v in record.items()},
        "report_updated": updated,
    }


def agent_notes(run_id: str, text: str) -> dict:
    try:
        return _LEDGER.record_note(run_id, text)
    except LedgerError as exc:
        return {"error": str(exc)}
