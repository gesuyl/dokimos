import asyncio
import json
from unittest.mock import Mock

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from dokimos.mcp import server
from dokimos.mcp.session import VmSession


def test_gray_box_tools_are_exposed():
    names = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert {"vm_discover", "vm_send_action", "vm_call"} <= names


def test_vm_capture_exposes_a_collector_enum():
    tools = asyncio.run(server.mcp.list_tools())
    schema = next(tool.inputSchema for tool in tools if tool.name == "vm_capture")

    assert set(schema["properties"]) == set(schema["required"]) == {"collector", "name"}
    collector = schema["properties"]["collector"]
    if "$ref" in collector:
        collector = schema["$defs"][collector["$ref"].rsplit("/", 1)[-1]]
    assert collector["type"] == "string"
    assert set(collector["enum"]) == {"os_arch", "disk_capacity"}
    assert schema["properties"]["name"]["type"] == "string"


def test_vm_capture_rpc_returns_the_run_evidence_reference(tmp_path, monkeypatch):
    ssh = Mock()
    ssh.run.return_value = (0, "Darwin arm64", "")
    session = VmSession(ssh_factory=lambda: ssh)
    session._run_dir = tmp_path
    monkeypatch.setattr(server, "_SESSION", session)

    [content] = asyncio.run(
        server.mcp.call_tool("vm_capture", {"collector": "os_arch", "name": "guest"})
    )

    assert content.type == "text"
    result = json.loads(content.text)
    assert result == {"ok": True, "rc": 0, "evidence": "evidence/agent/capture-guest.txt"}
    assert "Darwin arm64" in (tmp_path / result["evidence"]).read_text()


@pytest.mark.parametrize(
    "arguments",
    [
        {"command": "echo synthetic", "name": "probe"},
        {"collector": "os_arch; echo synthetic", "name": "probe"},
        {"collector": "disk_capacity /var", "name": "probe"},
    ],
)
def test_vm_capture_rejects_bad_rpc_arguments_before_ssh(tmp_path, monkeypatch, arguments):
    ssh_factory = Mock()
    session = VmSession(ssh_factory=ssh_factory)
    session._run_dir = tmp_path
    monkeypatch.setattr(server, "_SESSION", session)

    with pytest.raises(ToolError):
        asyncio.run(server.mcp.call_tool("vm_capture", arguments))

    ssh_factory.assert_not_called()
    assert not (tmp_path / "evidence").exists()
