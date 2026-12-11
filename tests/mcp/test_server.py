import asyncio

from dokimos.mcp import server


def _tool_names() -> set[str]:
    return {tool.name for tool in asyncio.run(server.mcp.list_tools())}


def test_assessment_and_agent_tools_are_exposed():
    assert {
        "dokimos_run_static",
        "dokimos_run_full",
        "dokimos_run_status",
        "dokimos_list_runs",
        "dokimos_list_findings",
        "dokimos_get_finding",
        "dokimos_coverage",
        "agent_playbooks",
        "agent_record_finding",
        "agent_notes",
    } <= _tool_names()


def test_interactive_vm_tools_retired():
    names = _tool_names()
    assert not {name for name in names if name.startswith("vm_")}, (
        "the 1.x SSH/Frida VM toolset retired with the 1.x stack"
    )
