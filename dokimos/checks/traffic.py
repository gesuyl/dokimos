"""Summarize proxy observations from the VM drive window."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.evidence.store import RunDir
from dokimos.net.guest_proxy import CANARY_HOST

_INFRA_HOSTS = {CANARY_HOST, "127.0.0.1", "localhost", "::1", "[::1]"}
_ARTIFACT = "network/drive-flows.json"
EVIDENCE_REL = Path("evidence") / _ARTIFACT


def vm_hosts_by_scheme(flows: list[dict], scheme: str) -> dict[str, int]:
    """Count captured requests by host after the flow lifecycle is collapsed."""
    hosts: dict[str, int] = {}
    for flow in flows:
        host = flow.get("host")
        if flow.get("scheme") != scheme or not isinstance(host, str):
            continue
        host = host.lower().rstrip(".")
        if host and not any(host == entry or host.endswith(f".{entry}") for entry in _INFRA_HOSTS):
            hosts[host] = hosts.get(host, 0) + 1
    return hosts


def write_drive_evidence(run: RunDir, flows: list[dict]) -> None:
    run.artifact(_ARTIFACT).write_text(json.dumps(flows, indent=2))
