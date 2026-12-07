"""Expose Dokimos operations as FastMCP tools."""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from dokimos.env.guest import VmMetadataCollector
from dokimos.mcp import agent, session, tools

mcp = FastMCP("dokimos")

_SESSION = session.VmSession()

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
    "vm_ensure": {},
    "vm_status": {},
    "vm_install": {"ipa": {"type": "string", "required": True}},
    "vm_rebind": {"vm_name": {"type": "string", "required": False}},
    "vm_launch": {"bundle_id": {"type": "string", "required": True}},
    "vm_screenshot": {},
    "vm_elements": {},
    "vm_tap_element": {"label": {"type": "string", "required": True}},
    "vm_tap": {
        "x": {"type": "number", "required": True},
        "y": {"type": "number", "required": True},
    },
    "vm_swipe": {
        "x1": {"type": "number", "required": True},
        "y1": {"type": "number", "required": True},
        "x2": {"type": "number", "required": True},
        "y2": {"type": "number", "required": True},
        "ms": {"type": "integer", "required": False},
    },
    "vm_type": {
        "text": {"type": "string", "required": True},
        "label": {"type": "string", "required": True},
    },
    "vm_webview_text": {},
    "vm_discover": {},
    "vm_send_action": {
        "selector": {"type": "string", "required": True},
        "index": {"type": "integer", "required": False},
    },
    "vm_call": {
        "selector": {"type": "string", "required": True},
        "target": {"type": "string", "required": False},
    },
    "vm_key": {"name": {"type": "string", "required": True}},
    "vm_capture": {
        "collector": {"type": "string", "enum": list(VmMetadataCollector), "required": True},
        "name": {"type": "string", "required": True},
    },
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
    """Start a full assessment (VM). Returns a run id immediately; poll dokimos_run_status."""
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
def vm_ensure() -> dict:
    """Start provisioning a fresh VM (ASYNC — returns immediately with
    {"status": "provisioning"}, or {"status": "busy"} while an install is in
    flight — one flight at a time). Poll vm_status() until
    {"status": "ready"}."""
    return _SESSION.ensure()


@mcp.tool()
def vm_status() -> dict:
    """Poll the async phases: installing | provisioning | ready | failed;
    no-vm when this session has no VM yet (call vm_ensure)."""
    return _SESSION.vm_status()


@mcp.tool()
def vm_install(ipa: str) -> dict:
    """Install an IPA on the session VM (or clone one first). ASYNC — returns
    {"status": "installing"} immediately; poll vm_status() for the run dir."""
    return _SESSION.install(Path(ipa))


@mcp.tool()
def vm_rebind(vm_name: str | None = None) -> dict:
    """Re-adopt a running assessment VM after a session lost its bindings
    (tool timeout, server restart); recovers the run dir. Idempotent."""
    return _SESSION.rebind(vm_name)


@mcp.tool()
def vm_launch(bundle_id: str) -> dict:
    """Launch an installed app by bundle id (uiopen, ps-verified; frida-spawn
    fallback when the uiopen route is dead — the response's `route` names
    which one launched the app)."""
    return _SESSION.launch(bundle_id)


@mcp.tool()
def vm_screenshot() -> dict:
    """Capture the VM screen into the session scratch dir; returns {"path"}."""
    return _SESSION.screenshot()


@mcp.tool()
def vm_elements() -> dict:
    """Classify the screen and read the frontmost app's element tree."""
    return _SESSION.elements()


@mcp.tool()
def vm_tap_element(label: str) -> dict:
    """Tap the center of the element whose accessibility label matches."""
    return _SESSION.tap_element(label)


@mcp.tool()
def vm_tap(x: float, y: float) -> dict:
    """Fractional tap; refused unless an elements() read grounds it this session."""
    return _SESSION.tap(x, y)


@mcp.tool()
def vm_swipe(x1: float, y1: float, x2: float, y2: float, ms: int = 300) -> dict:
    """Fractional swipe (sliders, scrolling); grounded like vm_tap."""
    return _SESSION.swipe(x1, y1, x2, y2, ms=ms)


@mcp.tool()
def vm_type(text: str, label: str) -> dict:
    """Type text into the labelled editable element (frida insertText, read-back verified).
    Text entry is frida insertText: on the first responder; the sock 'type' verb
    only sets the clipboard."""
    return _SESSION.type_text(text, label)


@mcp.tool()
def vm_webview_text() -> dict:
    """Read the frontmost WKWebView's URL and page text (title shuttle)."""
    return _SESSION.webview_text()


@mcp.tool()
def vm_discover() -> dict:
    """Map the app's controls (target-action pairs, labels optional) and the app
    delegate's methods — the grounding for vm_send_action / vm_call."""
    return _SESSION.discover()


@mcp.tool()
def vm_send_action(selector: str, index: int = 0) -> dict:
    """Fire a control's own target-action by selector (or label) instead of a
    tap; call vm_discover first to list the selectors."""
    return _SESSION.send_action(selector, index=index)


@mcp.tool()
def vm_call(selector: str, target: str | None = None) -> dict:
    """Invoke a method on the app delegate (default) or a class instance on
    screen; call vm_discover first."""
    return _SESSION.call(selector, target=target)


@mcp.tool()
def vm_key(name: str) -> dict:
    """Press a HID key (home/power/volup/voldown)."""
    return _SESSION.key(name)


@mcp.tool()
def vm_capture(collector: VmMetadataCollector, name: str) -> dict:
    """Save guest OS and architecture or root filesystem capacity as run evidence."""
    return _SESSION.capture(collector, name)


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
        usage=_SESSION.usage(),
    )


@mcp.tool()
def agent_notes(run_id: str, text: str) -> dict:
    """Append a redacted session-log note to the run's agent-notes.jsonl."""
    return agent.agent_notes(run_id, text)


def serve() -> None:
    mcp.run()  # stdio transport
