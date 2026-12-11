"""Expose Dokimos operations as FastMCP tools.

Assessment tools (run/read) and the MASTG agent tools. The 1.x interactive VM
tools (`vm_*`, driving a session over SSH/Frida) retired with the 1.x stack;
device control now lives in `dokimos run` over the vphone 2.x API.
"""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from dokimos.mcp import agent, tools

mcp = FastMCP("dokimos")

# Keep these schemas in sync with the exposed MCP functions.
TOOL_SPECS: dict[str, dict] = {
    "dokimos_run_static": {
        "ipa": {"type": "string", "required": True},
        "source": {"type": "string", "required": False},
    },
    "dokimos_run_full": {
        "ipa": {"type": "string", "required": True},
        "source": {"type": "string", "required": False},
    },
    "dokimos_run_status": {
        "run_id": {"type": "string", "required": True},
    },
    "dokimos_list_runs": {},
    "dokimos_list_findings": {
        "run_id": {"type": "string", "required": True},
        "check": {"type": "string", "required": False},
        "status": {"type": "string", "required": False},
    },
    "dokimos_get_finding": {
        "run_id": {"type": "string", "required": True},
        "finding_id": {"type": "string", "required": True},
    },
    "dokimos_coverage": {},
    "agent_playbooks": {"run_id": {"type": "string", "required": False}},
    "agent_record_finding": {
        "run_id": {"type": "string", "required": True},
        "playbook_id": {"type": "string", "required": True},
        "title": {"type": "string", "required": True},
        "severity": {"type": "string", "required": True},
        "status": {"type": "string", "required": True},
        "observed": {"type": "string", "required": True},
        "evidence_paths": {"type": "array", "required": True},
        "reproduction_note": {"type": "string", "required": False},
    },
    "agent_notes": {
        "run_id": {"type": "string", "required": True},
        "text": {"type": "string", "required": True},
    },
}


@mcp.tool()
def dokimos_run_static(ipa: str, source: str | None = None) -> dict:
    """Run a static-only assessment; returns run id, paths, per-check summary."""
    return tools.run_static(Path(ipa), source=Path(source) if source else None)


@mcp.tool()
def dokimos_run_full(ipa: str, source: str | None = None) -> dict:
    """Start a full assessment (vphone 2.x VM). Returns a run id immediately;
    poll dokimos_run_status."""
    return tools.start_full_run(Path(ipa), source=Path(source) if source else None)


@mcp.tool()
def dokimos_run_status(run_id: str) -> dict:
    return tools.run_status(run_id)


@mcp.tool()
def dokimos_list_runs() -> list[dict]:
    return tools.list_runs()


@mcp.tool()
def dokimos_list_findings(
    run_id: str, check: str | None = None, status: str | None = None
) -> list[dict]:
    return tools.list_findings(run_id, check=check, status=status)


@mcp.tool()
def dokimos_get_finding(run_id: str, finding_id: str) -> dict:
    return tools.get_finding(run_id, finding_id)


@mcp.tool()
def dokimos_coverage() -> dict:
    return tools.coverage_summary()


@mcp.tool()
def agent_playbooks(run_id: str | None = None) -> list[dict]:
    """List the MASTG agent playbooks (goal, steps, evidence bar, budget)."""
    return agent.agent_playbooks(run_id)


@mcp.tool()
def agent_record_finding(
    run_id: str,
    playbook_id: str,
    title: str,
    severity: str,
    status: str,
    observed: str,
    evidence_paths: list[str],
    reproduction_note: str = "",
) -> dict:
    """Record an agent finding. Structural bar: every evidence path must
    exist inside the run's evidence dir; confirmed additionally requires a
    reproduction note (else it records as needs-manual-review)."""
    return agent.agent_record_finding(
        run_id,
        playbook_id,
        title=title,
        severity=severity,
        status=status,
        observed=observed,
        evidence_paths=evidence_paths,
        reproduction_note=reproduction_note,
    )


@mcp.tool()
def agent_notes(run_id: str, text: str) -> dict:
    """Append a redacted session-log note to the run's agent-notes.jsonl."""
    return agent.agent_notes(run_id, text)


def serve() -> None:
    mcp.run()  # stdio transport
