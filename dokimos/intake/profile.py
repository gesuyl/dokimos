"""Provisioning profile decoding via macOS `security cms -D`."""

from __future__ import annotations

import plistlib
import tempfile
from dataclasses import dataclass

from dokimos.host.runner import CommandRunner, LocalCommandRunner


@dataclass(frozen=True)
class ProfileInfo:
    name: str
    team: str
    expires_iso: str | None
    get_task_allow: bool
    beta: bool
    provisioned_devices: int
    application_id: str | None = None  # Entitlements["application-identifier"]

    def matches_bundle_id(self, bundle_id: str) -> bool | None:
        """Compare the app's bundle ID with the profile's exact or wildcard App ID."""
        prefix, _, pattern = (self.application_id or "").partition(".")
        if not prefix or not pattern or bundle_id in {"", "?"}:
            return None
        if pattern == "*":
            return True
        if pattern.endswith(".*"):
            return bundle_id.startswith(pattern[:-1])
        return bundle_id == pattern


def parse_profile(cms_blob: bytes, runner: CommandRunner | None = None) -> ProfileInfo | None:
    if not cms_blob:
        return None
    runner = runner or LocalCommandRunner()
    with tempfile.NamedTemporaryFile(suffix=".mobileprovision") as tmp:
        tmp.write(cms_blob)
        tmp.flush()
        res = runner.run(["/usr/bin/security", "cms", "-D", "-i", tmp.name], timeout=30)
    if res.returncode != 0:
        return None
    data = plistlib.loads(res.stdout.encode())
    entitlements = data.get("Entitlements", {})
    expires = data.get("ExpirationDate")
    return ProfileInfo(
        name=str(data.get("Name", "?")),
        team=str(data.get("TeamName", "?")),
        expires_iso=expires.isoformat() if hasattr(expires, "isoformat") else None,
        get_task_allow=bool(entitlements.get("get-task-allow", False)),
        beta=bool(entitlements.get("beta-reports-active", False)),
        provisioned_devices=len(data.get("ProvisionedDevices", []) or []),
        application_id=str(entitlements.get("application-identifier", "")) or None,
    )
