"""Render agent-executed MASTG tests and their outcomes."""

from __future__ import annotations

import fcntl
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from dokimos.evidence.atomic import atomic_write_text

SECTION = "## Agent-executed tests"


@contextmanager
def agent_write_lock(run_dir: Path) -> Iterator[None]:
    """Serialize updates to this run's agent ledger and report across processes."""
    with (run_dir / ".agent.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def agent_section_md(run_dir: Path) -> str:
    findings = (
        json.loads((run_dir / "agent-findings.json").read_text())
        if (run_dir / "agent-findings.json").is_file()
        else []
    )
    notes = run_dir / "agent-notes.jsonl"
    notes_count = sum(1 for _ in notes.open(encoding="utf-8")) if notes.is_file() else 0
    lines = [SECTION, "", f"- agent notes: {notes_count} entries (`agent-notes.jsonl`)", ""]
    if not findings:
        lines += ["- none recorded", ""]
        return "\n".join(lines)
    by_playbook: dict[str, list[dict]] = {}
    for record in findings:
        by_playbook.setdefault(record["playbook_id"], []).append(record)
    for playbook_id in sorted(by_playbook):
        records = by_playbook[playbook_id]
        lines.append(f"### {playbook_id} — {records[-1]['outcome']}")
        lines.append("")
        for record in records:
            lines += [
                f"- **{record['id']}** [{record['severity'].upper()}] "
                f"{record['title']} ({record['status']})",
                f"  - evidence: {', '.join(record['evidence']) or 'n/a'}",
                f"  - observed: {record['observed']}",
                f"  - reproduction: {record['reproduction_note'] or 'n/a'}",
                f"  - budget spent: {json.dumps(record.get('budget') or {})}",
            ]
        lines.append("")
    return "\n".join(lines)


def write_base_report(run_dir: Path, body: str) -> None:
    """Publish the pipeline report with any findings recorded before it was ready."""
    with agent_write_lock(run_dir):
        if (run_dir / "agent-findings.json").is_file():
            body += "\n" + agent_section_md(run_dir) + "\n"
        atomic_write_text(run_dir / "report.md", body)


def append_agent_section(run_dir: Path) -> bool:
    """Replace the agent section while the caller holds the run's write lock.

    Return False if the run has no report.md yet (install-only runs).
    """
    report = run_dir / "report.md"
    if not report.is_file():
        return False
    body = report.read_text(encoding="utf-8")
    base, heading, _ = body.partition(f"\n{SECTION}\n\n")
    if heading:
        body = base.rstrip("\n") + "\n"
    atomic_write_text(report, body + "\n" + agent_section_md(run_dir) + "\n")
    return True
