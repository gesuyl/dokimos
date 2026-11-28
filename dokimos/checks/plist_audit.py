"""S3 plist-audit: permission/scheme inventory + ATS policy findings."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.strings import extract_strings
from dokimos.report.model import Finding

_NAME = "plist-audit"
_EVIDENCE = "evidence/plist/inventory.json"

# Curated description key -> binary API-indicator needles (MASTG-TEST-0360).
# UIImagePicker is deliberately NOT a photo-library needle: substring matching
# would let any UIImagePickerController reference satisfy it (collision).
_PURPOSE: dict[str, tuple[str, ...]] = {
    "NSCameraUsageDescription": ("AVCaptureDevice", "UIImagePickerController"),
    "NSPhotoLibraryUsageDescription": ("PHPhotoLibrary",),
    "NSLocationWhenInUseUsageDescription": ("CLLocationManager",),
    "NSMicrophoneUsageDescription": ("AVAudioRecorder", "AVAudioSession"),
    "NSContactsUsageDescription": ("CNContactStore", "ABAddressBook"),
    "NSBluetoothAlwaysUsageDescription": ("CBPeripheralManager", "CBCentralManager"),
    "NSFaceIDUsageDescription": ("LAContext",),
    "NSUserTrackingUsageDescription": ("ATTrackingManager",),
}


def _inventory(info: dict) -> dict:
    permissions = sorted(k for k in info if k.startswith("NS") and k.endswith("UsageDescription"))
    schemes = sorted(
        s
        for url_type in info.get("CFBundleURLTypes", [])
        for s in url_type.get("CFBundleURLSchemes", [])
    )
    ats_exceptions = [
        {
            "domain": domain,
            "allows_insecure": bool(policy.get("NSExceptionAllowsInsecureHTTPLoads")),
            "includes_subdomains": bool(policy.get("NSIncludesSubdomains")),
            "minimum_tls": str(policy.get("NSExceptionMinimumTLSVersion", "")),
            "requires_ct": bool(policy.get("NSRequiresCertificateTransparency")),
        }
        for domain, policy in sorted(
            info.get("NSAppTransportSecurity", {}).get("NSExceptionDomains", {}).items()
        )
    ]
    url_types = [
        {
            "name": str(t.get("CFBundleURLName", "")),
            "role": str(t.get("CFBundleURLRole", "")),
            "schemes": list(t.get("CFBundleURLSchemes", [])),
        }
        for t in info.get("CFBundleURLTypes", [])
    ]
    return {
        "permissions": permissions,
        "schemes": schemes,
        "ats": info.get("NSAppTransportSecurity", {}),
        "ats_exceptions": ats_exceptions,
        "url_types": url_types,
    }


def _run(ctx: CheckContext) -> list[Finding]:
    info = plistlib.loads(ctx.plist_path.read_bytes())
    inv = _inventory(info)
    ctx.run.artifact("plist/inventory.json").write_text(json.dumps(inv, indent=2))
    findings: list[Finding] = []
    if inv["permissions"] or inv["schemes"]:
        notes_parts = (
            inv["permissions"]
            + [f"scheme:{s}" for s in inv["schemes"]]
            + [f"url-type:{u['name']}({u['role']})" for u in inv["url_types"]]
        )
        if inv["url_types"]:
            notes_parts.append(
                "universal links: see entitlements-audit (associated-domains entitlement)"
            )
        notes = "; ".join(notes_parts)
        findings.append(
            Finding(
                id="plist-inventory",
                check=_NAME,
                title="Permission & URL-scheme inventory",
                masvs_refs=("MASVS-PLATFORM-1",),
                severity="info",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes=notes,
                preview="",
            )
        )
    if inv["ats"].get("NSAllowsArbitraryLoads"):
        findings.append(
            Finding(
                id="plist-ats-1",
                check=_NAME,
                title="ATS disabled app-wide (NSAllowsArbitraryLoads)",
                masvs_refs=("MASVS-PLATFORM-1",),
                severity="medium",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes="Info.plist allows arbitrary cleartext loads; corroborate with the "
                "cleartext-traffic check's observed flows",
                preview="",
                mastg_refs=("MASTG-TEST-0322",),
            )
        )
    for i, (domain, policy) in enumerate(
        sorted(inv["ats"].get("NSExceptionDomains", {}).items()), 1
    ):
        if policy.get("NSExceptionAllowsInsecureHTTPLoads"):
            findings.append(
                Finding(
                    id=f"plist-ats-domain-{i}",
                    check=_NAME,
                    title=f"ATS exception for {domain} allows insecure loads",
                    masvs_refs=("MASVS-PLATFORM-1",),
                    severity="medium",
                    status="confirmed",
                    evidence=(Path(_EVIDENCE),),
                    notes=f"NSExceptionDomains['{domain}']",
                    preview="",
                    mastg_refs=("MASTG-TEST-0342",),
                )
            )
    # Purpose strings (MASTG-TEST-0360): indicator correlation is heuristic —
    # an absent key stays needs-manual-review; an empty VALUE is a plist fact.
    strings = extract_strings(ctx.binary_path.read_bytes()) if ctx.binary_path.is_file() else []
    texts = [text for _off, text in strings]
    for key, needles in _PURPOSE.items():
        matched = [n for n in needles if any(n in t for t in texts)]
        if not matched:
            continue
        value = str(info.get(key, "") or "").strip()
        if value:
            continue
        findings.append(
            Finding(
                id=f"plist-purpose-{key.removesuffix('UsageDescription').lower()}",
                check=_NAME,
                title=f"Missing or empty usage description: {key}",
                masvs_refs=("MASVS-PLATFORM-1",),
                mastg_refs=("MASTG-TEST-0360",),
                severity="medium",
                status="confirmed" if key in info else "needs-manual-review",
                evidence=(Path(_EVIDENCE),),
                notes=(
                    f"{key} is empty in Info.plist while the binary references {', '.join(matched)}"
                    if key in info
                    else f"binary references {', '.join(matched)} but Info.plist has no {key}"
                ),
                preview="",
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="Info.plist permission/scheme inventory + ATS policy audit",
    masvs_refs=("MASVS-PLATFORM-1",),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=("MASTG-TEST-0322", "MASTG-TEST-0342", "MASTG-TEST-0360"),
)
