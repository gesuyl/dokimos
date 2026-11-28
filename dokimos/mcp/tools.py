"""MCP tool layer: runs & findings. Plain functions (the FastMCP wrappers in
server.py are one line each) so tests exercise the contract without stdio.
Every string that could carry observed data passes through redact() — the
server returns paths + redacted summaries, never raw evidence bytes."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import count
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig, load_config
from dokimos.evidence.redact import redact
from dokimos.evidence.store import RunStore
from dokimos.pipeline.run import RunAborted, RunOutcome, run_assessment

# finding fields exposed by list_findings/get_finding — preview and evidence
# bytes stay in the store; only these (plus redacted evidence PATHS in
# get_finding) leave it.
_FIELDS = ("id", "check", "title", "severity", "status", "masvs_refs", "mastg_refs", "notes")


def _runs_root() -> Path:
    return RunStore()._base  # noqa: SLF001 — same policy the store itself encodes


def _redact_json(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_json(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_json(v) for k, v in value.items()}
    return value


@dataclass
class _RunRecord:
    run_id: str
    outcome: RunOutcome | None = None
    error: str | None = None
    done: bool = False


@dataclass
class RunRegistry:
    """One active run at a time — the server owns a single VM.

    ONE caller-visible id per run: `start_full_run` pre-assigns it
    (`full-<HHMMSS>-<seq>`); when the wrapped run resolves, the outcome (and
    its run dir, aliased into `_records`) lands in that same record, so
    `run_status(<id>)` reports the real findings/report paths. The registry
    never spawns vphone-cli itself — `run_assessment` does, on the worker
    thread."""

    _records: dict[str, _RunRecord] = field(default_factory=dict)
    _active: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self, run_id: str, target: Callable[[], RunOutcome]) -> dict:
        with self._lock:
            if self._active is not None:
                active = self._records.get(self._active)
                if active is not None and not active.done:
                    return {
                        "error": f"run {self._active} is still active",
                        "active_run_id": self._active,
                    }
            self._records[run_id] = _RunRecord(run_id=run_id)
            self._active = run_id
        thread = threading.Thread(target=self._drive, args=(run_id, target), daemon=True)
        thread.start()
        return {"run_id": run_id, "status": "running"}

    def _drive(self, run_id: str, target: Callable[[], RunOutcome]) -> None:
        record = self._records[run_id]
        try:
            outcome = target()
        except RunAborted as exc:
            record.error = f"{exc} — diagnosis: {exc.diagnosis}"
        except Exception as exc:  # noqa: BLE001 — surfaced via run_status
            record.error = f"{type(exc).__name__}: {exc}"
        else:
            record.outcome = outcome
            with self._lock:
                # Alias under the run-dir name so list_runs (dir-keyed) sees
                # the resolved state; the caller-visible id stays run_id.
                self._records[outcome.run_dir.name] = record
        finally:
            record.done = True

    def status(self, run_id: str) -> dict:
        record = self._records.get(run_id)
        if record is None:
            return {"error": f"unknown run {run_id!r}"}
        if not record.done:
            return {"run_id": run_id, "status": "running"}
        result: dict = {
            "run_id": run_id,
            "status": "complete" if record.outcome is not None else "failed",
        }
        if record.error:
            result["error"] = redact(record.error)
        if record.outcome is not None:
            result["run_dir"] = str(record.outcome.run_dir)
            result["findings_path"] = str(record.outcome.findings_path)
            result["report_path"] = str(record.outcome.report_path)
        return result


_REGISTRY = RunRegistry()
_SEQ = count()


def _checks_summary(outcome: RunOutcome) -> list[dict]:
    data = json.loads(outcome.findings_path.read_text())
    return [
        {"check": c["check"], "status": c["status"], "findings_count": len(c.get("findings") or [])}
        for c in data["checks"]
    ]


def run_static(
    ipa: Path, *, source: Path | None = None, config: DokimosConfig | None = None
) -> dict:
    cfg = config or load_config()
    try:
        outcome = run_assessment(ipa, cfg, static_only=True, source=source)
    except RunAborted as exc:
        return {"error": redact(f"{exc} — diagnosis: {exc.diagnosis}")}
    return {
        "run_id": outcome.run_dir.name,
        "run_dir": str(outcome.run_dir),
        "findings_path": str(outcome.findings_path),
        "report_path": str(outcome.report_path),
        "checks": _checks_summary(outcome),
    }


def start_full_run(
    ipa: Path, *, source: Path | None = None, config: DokimosConfig | None = None
) -> dict:
    cfg = config or load_config()

    def _target() -> RunOutcome:
        return run_assessment(ipa, cfg, source=source)

    run_id = f"full-{time.strftime('%H%M%S')}-{next(_SEQ)}"
    return _REGISTRY.start(run_id, _target)


def run_status(run_id: str) -> dict:
    return _REGISTRY.status(run_id)


def list_runs() -> list[dict]:
    runs = []
    for path in sorted(_runs_root().glob("assess-*"), reverse=True)[:50]:
        record = _REGISTRY._records.get(path.name)  # noqa: SLF001
        if record is not None:
            state = "complete" if record.outcome is not None else "failed"
        else:
            # Outside the live registry (earlier process / static run): a run
            # dir holding findings.json completed; anything else is unknown.
            state = "complete" if (path / "findings.json").is_file() else "unknown"
        runs.append({"run_id": path.name, "status": state})
    return runs


def list_findings(
    run_id: str, *, check: str | None = None, status: str | None = None
) -> list[dict]:
    rows = []
    for entry in _load_findings(run_id):
        if check is not None and entry["check"] != check:
            continue
        for finding in entry.get("findings") or []:
            if status is not None and finding["status"] != status:
                continue
            rows.append(_redact_json({k: finding.get(k) for k in _FIELDS}))
    return rows


def get_finding(run_id: str, finding_id: str) -> dict:
    for entry in _load_findings(run_id):
        for finding in entry.get("findings") or []:
            if finding.get("id") != finding_id:
                continue
            row = _redact_json({k: finding.get(k) for k in _FIELDS})
            row["evidence"] = _redact_json([str(p) for p in finding.get("evidence") or []])
            return row
    return {"error": f"no finding {finding_id!r} in run {run_id!r}"}


def _load_findings(run_id: str) -> list[dict]:
    path = _runs_root() / run_id / "findings.json"
    if not path.is_file():
        return []
    return json.loads(path.read_text()).get("checks", [])


def coverage_summary() -> dict:
    from dokimos.agent.coverage import agent_refs
    from dokimos.checks.registry import CHECKS  # lazy: registry's PEP 562 tuple
    from dokimos.mastg.catalog import load_catalog
    from dokimos.mastg.matrix import build_rows, load_overlay, registry_refs

    refs = {**registry_refs(CHECKS), **agent_refs()}
    rows = build_rows(load_catalog(), refs, load_overlay())
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1
    counts["total"] = len(rows)
    return counts
