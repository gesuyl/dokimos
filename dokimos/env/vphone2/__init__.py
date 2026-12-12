"""The vphone 2.x substrate layer.

vphone 2.x (the Core Bundle's `vphone-cli` + `vphoned`) owns machine lifecycle,
provisioning (bootstrap + templates/slimming) and the full guest control plane.
Dokimos drives `vphone-cli` directly for the host and machine work, keeps guest
control on `vphone.sock`, and adds only the assessment product on top.
"""

from __future__ import annotations

from dokimos.env.vphone2 import net, snapshot
from dokimos.env.vphone2.bundle import bundle_executable, bundle_path, ensure_bundle, library_root
from dokimos.env.vphone2.create import CreateResult, CreateRunner
from dokimos.env.vphone2.drive import DriveResult, StepResult, VphoneDrive
from dokimos.env.vphone2.errors import (
    GuestError,
    Plane,
    TransportError,
    Vphone2Error,
    classify_code,
)
from dokimos.env.vphone2.install import (
    InstalledApp,
    InstallError,
    install_app,
    install_ipa,
    sign_ipa,
)
from dokimos.env.vphone2.machine import Machine, machine_dir, machines_root, socket_path
from dokimos.env.vphone2.net import configure_guest_proxy, install_ca, prepare_guest_network
from dokimos.env.vphone2.provision import (
    ProvisionReport,
    TierOutcome,
    ensure_bundle_tier,
    ensure_host_policy_tier,
    host_status,
    provision_host,
)
from dokimos.env.vphone2.rpc import Rpc, VphonedRPC
from dokimos.env.vphone2.session import (
    Element,
    Foreground,
    Frame,
    LaunchResult,
    VphoneSession,
    parse_element,
)
from dokimos.env.vphone2.snapshot import (
    flush_preferences,
    keychain_items,
    list_files,
    locate_data_container,
    read_bytes,
    snapshot_container,
)
from dokimos.env.vphone2.vphone import VphoneCLI

__all__ = [
    "CreateResult",
    "CreateRunner",
    "DriveResult",
    "Element",
    "Foreground",
    "Frame",
    "GuestError",
    "InstallError",
    "InstalledApp",
    "LaunchResult",
    "Machine",
    "Plane",
    "ProvisionReport",
    "Rpc",
    "StepResult",
    "TierOutcome",
    "TransportError",
    "Vphone2Error",
    "VphoneCLI",
    "VphoneDrive",
    "VphoneSession",
    "VphonedRPC",
    "bundle_executable",
    "bundle_path",
    "classify_code",
    "configure_guest_proxy",
    "ensure_bundle",
    "ensure_bundle_tier",
    "ensure_host_policy_tier",
    "flush_preferences",
    "host_status",
    "install_app",
    "install_ca",
    "install_ipa",
    "keychain_items",
    "library_root",
    "list_files",
    "locate_data_container",
    "machine_dir",
    "machines_root",
    "net",
    "parse_element",
    "prepare_guest_network",
    "provision_host",
    "read_bytes",
    "sign_ipa",
    "snapshot",
    "snapshot_container",
    "socket_path",
]
