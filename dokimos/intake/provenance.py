"""IPA provenance: dev vs TestFlight vs App Store (FairPlay)."""

from __future__ import annotations

import plistlib
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dokimos.host.runner import CommandRunner, LocalCommandRunner
from dokimos.intake.macho import parse_cryptid
from dokimos.intake.profile import ProfileInfo, parse_profile

Kind = Literal["dev", "testflight", "appstore", "unsigned"]


@dataclass(frozen=True)
class Provenance:
    kind: Kind
    cryptid: int
    bundle_id: str
    profile: ProfileInfo | None
    notes: str

    @property
    def supported(self) -> bool:
        return self.kind in {"dev", "testflight"}


def inspect_ipa(ipa_path: Path, runner: CommandRunner | None = None) -> Provenance:
    runner = runner or LocalCommandRunner()
    with zipfile.ZipFile(ipa_path) as zf:
        app_dirs = sorted(
            n.split("/")[1] for n in zf.namelist() if n.startswith("Payload/") and n.count("/") >= 2
        )
        if not app_dirs:
            raise ValueError(f"{ipa_path}: no Payload/*.app bundle found")
        app = f"Payload/{app_dirs[0]}"
        info = plistlib.loads(zf.read(f"{app}/Info.plist"))
        executable = info.get("CFBundleExecutable")
        if not executable:
            raise ValueError(f"{ipa_path}: Info.plist has no CFBundleExecutable")
        binary = zf.read(f"{app}/{executable}")
        try:
            profile_bytes = zf.read(f"{app}/embedded.mobileprovision")
        except KeyError:
            profile_bytes = b""
    profile = parse_profile(profile_bytes, runner)
    cryptid = parse_cryptid(binary)
    bundle_id = str(info.get("CFBundleIdentifier", "?"))
    return _classify(cryptid, bundle_id, profile)


def _classify(cryptid: int, bundle_id: str, profile: ProfileInfo | None) -> Provenance:
    if profile is not None and profile.get_task_allow:
        return Provenance(
            "dev", cryptid, bundle_id, profile, "get-task-allow profile; debuggable dev build"
        )
    if profile is not None and profile.beta:
        return Provenance(
            "testflight",
            cryptid,
            bundle_id,
            profile,
            "beta-reports-active profile; TestFlight build",
        )
    if cryptid >= 1:
        return Provenance(
            "appstore",
            cryptid,
            bundle_id,
            profile,
            "FairPlay-encrypted executable (cryptid=1)",
        )
    if profile is None:
        return Provenance(
            "unsigned",
            cryptid,
            bundle_id,
            profile,
            "Unsigned IPA. Pass --allow-unsigned to install it.",
        )
    return Provenance(
        "appstore",
        cryptid,
        bundle_id,
        profile,
        "Distribution profile without developer or TestFlight markers.",
    )
