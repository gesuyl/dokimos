"""IPA provenance from Mach-O metadata and the embedded provisioning profile."""

from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dokimos.host.runner import CommandRunner, LocalCommandRunner
from dokimos.intake.extract import read_main_bundle
from dokimos.intake.macho import has_code_signature, parse_cryptid, validate_macho
from dokimos.intake.profile import ProfileInfo, parse_profile

Kind = Literal["dev", "testflight", "appstore", "distribution", "unsigned"]


@dataclass(frozen=True)
class Provenance:
    kind: Kind
    cryptid: int
    bundle_id: str
    profile: ProfileInfo | None
    notes: str

    @property
    def supported(self) -> bool:
        return self.cryptid <= 0 and self.kind in {"dev", "testflight"}


def inspect_ipa(ipa_path: Path, runner: CommandRunner | None = None) -> Provenance:
    runner = runner or LocalCommandRunner()
    with zipfile.ZipFile(ipa_path) as archive:
        main = read_main_bundle(archive)
        binary = main.binary_bytes
        try:
            validate_macho(binary)
        except ValueError as exc:
            raise ValueError(f"{ipa_path}: invalid executable {main.executable!r}: {exc}") from exc
        profile_path = f"{main.archive_app_path}/embedded.mobileprovision"
        profiles = [entry for entry in archive.infolist() if entry.filename == profile_path]
        if len(profiles) > 1:
            raise ValueError(f"{ipa_path}: duplicate archive member {profile_path}")
        profile_bytes = archive.read(profiles[0]) if profiles else b""
    profile = parse_profile(profile_bytes, runner)
    cryptid = parse_cryptid(binary)
    bundle_id = str(main.info.get("CFBundleIdentifier", "?"))
    return _classify(cryptid, bundle_id, profile, bool(profiles), has_code_signature(binary))


def _classify(
    cryptid: int,
    bundle_id: str,
    profile: ProfileInfo | None,
    has_profile: bool,
    has_signature: bool,
) -> Provenance:
    if cryptid > 0:
        return Provenance(
            "appstore",
            cryptid,
            bundle_id,
            profile,
            f"FairPlay-encrypted executable (cryptid={cryptid})",
        )
    if profile is not None and profile.get_task_allow:
        return Provenance(
            "dev",
            cryptid,
            bundle_id,
            profile,
            "Development provisioning profile allows get-task-allow.",
        )
    if profile is not None and profile.beta:
        return Provenance(
            "testflight",
            cryptid,
            bundle_id,
            profile,
            "Provisioning profile with the TestFlight beta-reports-active marker.",
        )
    if has_profile or has_signature:
        observed = (
            "an embedded provisioning profile" if has_profile else "a Mach-O code signature command"
        )
        return Provenance(
            "distribution",
            cryptid,
            bundle_id,
            profile,
            f"Unencrypted executable with {observed}. Distribution channel unverified.",
        )
    return Provenance(
        "unsigned",
        cryptid,
        bundle_id,
        profile,
        "Unsigned IPA. Pass --allow-unsigned to install it.",
    )
