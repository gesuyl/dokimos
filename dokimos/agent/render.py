"""Render agent-executed MASTG tests and their outcomes."""

from __future__ import annotations

import json
from pathlib import Path

SECTION = "## Agent-executed tests"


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
                f"  - budget spent: {json.dumps(record.get('budget') or {{}})}",
            ]
        lines.append("")
    return "\n".join(lines)


def append_agent_section(run_dir: Path) -> bool:
    """(Re)write the agent section at the END of report.md. False when the
    run has no report.md yet (install-only runs)."""
    report = run_dir / "report.md"
    if not report.is_file():
        return False
    body = report.read_text(encoding="utf-8")
    if SECTION in body:
        body = body.split(SECTION, 1)[0].rstrip("\n") + "\n"
    report.write_text(body + "\n" + agent_section_md(run_dir) + "\n", encoding="utf-8")
    return True
