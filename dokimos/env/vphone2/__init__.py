"""The vphone 2.x substrate layer.

vphone 2.x (`VPhone.bundle` + `vphoned` + `vphone-launchpad-cli`) owns machine
lifecycle, provisioning (bootstrap + templates/slimming) and the full guest
control plane. Dokimos keeps only a thin client over it plus the assessment
product.
"""

from __future__ import annotations

from dokimos.env.vphone2 import net, snapshot
from dokimos.env.vphone2.cli import CliRpc, LaunchpadCLI, LaunchpadStatus, find_launchpad_cli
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
    ensure_bundle,
    ensure_host_setup,
    ensure_launchpad_app,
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

__all__ = [
    "CliRpc",
    "DriveResult",
    "Element",
    "Foreground",
    "Frame",
    "GuestError",
    "InstallError",
    "InstalledApp",
    "LaunchResult",
    "LaunchpadCLI",
    "LaunchpadStatus",
    "Machine",
    "Plane",
    "ProvisionReport",
    "Rpc",
    "StepResult",
    "TierOutcome",
    "TransportError",
    "Vphone2Error",
    "VphoneDrive",
    "VphoneSession",
    "VphonedRPC",
    "classify_code",
    "configure_guest_proxy",
    "ensure_bundle",
    "ensure_host_setup",
    "ensure_launchpad_app",
    "find_launchpad_cli",
    "flush_preferences",
    "install_app",
    "install_ca",
    "install_ipa",
    "keychain_items",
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
