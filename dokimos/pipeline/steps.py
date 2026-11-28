"""Share guest reconnection code between assessment workflows."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig
from dokimos.env.guest import GuestLocator
from dokimos.env.ssh import wait_ssh_ready


def reconnect_ssh(config: DokimosConfig, vm_name: str, run_logs: Path) -> Any:
    root = config.vphone_root or Path.home() / ".vphone"
    fresh_ip = GuestLocator(None, root / "VMs").resolve(
        vm_name or "", run_logs / "vm-launch.log", timeout=180
    )
    return wait_ssh_ready(fresh_ip, replace(config.ssh, user="root"))
