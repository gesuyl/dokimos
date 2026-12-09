"""The vphone 2.x substrate layer.

vphone 2.x (`VPhone.bundle` + `vphoned` + `vphone-launchpad-cli`) owns machine
lifecycle, provisioning (bootstrap + templates/slimming) and the full guest
control plane. Dokimos keeps only a thin client over it plus the assessment
product. See `docs/foundations/repivot-vphone-2x.md`.
"""

from __future__ import annotations

from dokimos.env.vphone2.cli import CliRpc, LaunchpadCLI, LaunchpadStatus, find_launchpad_cli
from dokimos.env.vphone2.drive import DriveResult, StepResult, VphoneDrive
from dokimos.env.vphone2.errors import (
    GuestError,
    Plane,
    TransportError,
    Vphone2Error,
    classify_code,
)
from dokimos.env.vphone2.machine import Machine, machine_dir, machines_root, socket_path
from dokimos.env.vphone2.rpc import Rpc, VphonedRPC
from dokimos.env.vphone2.session import (
    Element,
    Foreground,
    Frame,
    LaunchResult,
    VphoneSession,
    parse_element,
)

__all__ = [
    "CliRpc",
    "DriveResult",
    "Element",
    "Foreground",
    "Frame",
    "GuestError",
    "LaunchResult",
    "LaunchpadCLI",
    "LaunchpadStatus",
    "Machine",
    "Plane",
    "Rpc",
    "StepResult",
    "TransportError",
    "Vphone2Error",
    "VphoneDrive",
    "VphoneSession",
    "VphonedRPC",
    "classify_code",
    "find_launchpad_cli",
    "machine_dir",
    "machines_root",
    "parse_element",
    "socket_path",
]
