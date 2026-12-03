"""Record the findings, notes, and budget usage for an agent run."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from dokimos.evidence.redact import redact
from dokimos.evidence.store import runs_root as default_runs_root

_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_STATUSES = {"confirmed", "needs-manual-review"}


class LedgerError(ValueError):
    """A structural-bar violation — surfaced as an error dict at the tool
    boundary, never a silent record below the bar."""


class AgentLedger:
    def __init__(self, runs_root: Path | None = None) -> None:
        self._root = runs_root if runs_root is not None else default_runs_root()

    def _run_dir(self, run_id: str) -> Path:
        run_dir = self._root / run_id
        if not run_dir.is_dir():
            raise LedgerError(f"no run {run_id!r} under {self._root}")
        return run_dir

    def _resolve_evidence(self, run_dir: Path, paths: list[str]) -> tuple[Path, ...]:
        if not paths:
            raise LedgerError(
                "no artifact path, no finding — every finding references at least "
                "one artifact in the run's evidence directory"
            )
        resolved: list[Path] = []
        for raw in paths:
            path = Path(raw) if Path(raw).is_absolute() else run_dir / raw
            path = path.resolve()
            if not path.is_relative_to(run_dir.resolve()):
                raise LedgerError(f"evidence path {raw!r} is outside the run dir")
            if not path.is_file():
                raise LedgerError(f"evidence artifact {raw!r} does not exist in the run")
            resolved.append(path)
        return tuple(resolved)

    def record_finding(
        self,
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
        from dokimos.agent.playbooks import Budget, load_playbooks

        run_dir = self._run_dir(run_id)
        playbook = next((p for p in load_playbooks() if p.test_id == playbook_id), None)
        if playbook is None:
            raise LedgerError(f"no playbook for {playbook_id!r}")
        if severity not in _SEVERITIES:
            raise LedgerError(f"severity {severity!r} not in {sorted(_SEVERITIES)}")
        if status not in _STATUSES:
            raise LedgerError(f"status {status!r} not in {sorted(_STATUSES)}")
        evidence = self._resolve_evidence(run_dir, evidence_paths)

        record_status = status
        downgrade = ""
        if status == "confirmed" and not reproduction_note.strip():
            record_status = "needs-manual-review"
            downgrade = " [downgraded: confirmed requires a reproduction note]"

        budget: Budget = playbook.budget
        outcome = "attempted"
        if record_status == "confirmed":
            outcome = "confirmed"
        if usage is not None and (
            usage.get("reads", 0) > budget.reads
            or usage.get("taps", 0) > budget.taps
            or usage.get("wall_secs", 0) > budget.wall_secs
        ):
            outcome = "budget-exhausted"

        existing = self.findings(run_id)
        seq = sum(1 for r in existing if r["playbook_id"] == playbook_id) + 1
        record = {
            "id": f"agent-{playbook_id}-{seq}",
            "playbook_id": playbook_id,
            "check": "agent",
            "title": redact(title),
            "severity": severity,
            "status": record_status,
            "observed": redact(observed),
            "evidence": [str(p.relative_to(run_dir)) for p in evidence],
            "reproduction_note": redact(reproduction_note) + downgrade,
            "budget": dict(usage) if usage is not None else {},
            "outcome": outcome,
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        existing.append(record)
        (run_dir / "agent-findings.json").write_text(json.dumps(existing, indent=2))
        return record

    def record_note(self, run_id: str, text: str) -> dict:
        run_dir = self._run_dir(run_id)
        note = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "text": redact(text)}
        with (run_dir / "agent-notes.jsonl").open("a") as handle:
            handle.write(json.dumps(note) + "\n")
        return {"ok": True, "path": "agent-notes.jsonl"}

    def findings(self, run_id: str) -> list[dict]:
        path = self._run_dir(run_id) / "agent-findings.json"
        if not path.is_file():
            return []
        return json.loads(path.read_text())
