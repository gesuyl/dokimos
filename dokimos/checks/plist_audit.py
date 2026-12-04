"""S3 plist-audit: permission/scheme inventory + ATS policy findings."""

from __future__ import annotations

import json
import plistlib
from dataclasses import replace
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.runner import CheckIncomplete
from dokimos.intake.strings import extract_strings
from dokimos.report.model import Finding

_NAME = "plist-audit"
_CLEARTEXT = "MASTG-TEST-0322"
_WEAK_TLS = "MASTG-TEST-0342"
_SCOPED_ATS = (
    ("NSAllowsArbitraryLoadsForMedia", "media", "AVFoundation media"),
    ("NSAllowsArbitraryLoadsInWebContent", "web", "WebViews"),
    ("NSAllowsLocalNetworking", "local", "local networking"),
)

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
    ats = info.get("NSAppTransportSecurity", {})
    if not isinstance(ats, dict):
        raise ValueError("NSAppTransportSecurity must be a dictionary")
    for key in ("NSAllowsArbitraryLoads", *(key for key, _, _ in _SCOPED_ATS)):
        if key in ats and not isinstance(ats[key], bool):
            raise ValueError(f"NSAppTransportSecurity.{key} must be a Boolean")
    domains = ats.get("NSExceptionDomains", {})
    if not isinstance(domains, dict):
        raise ValueError("NSExceptionDomains must be a dictionary")
    ats_exceptions = []
    for domain, policy in sorted(domains.items()):
        if not isinstance(policy, dict):
            raise ValueError(f"NSExceptionDomains[{domain!r}] must be a dictionary")
        for key in (
            "NSExceptionAllowsInsecureHTTPLoads",
            "NSIncludesSubdomains",
            "NSExceptionRequiresForwardSecrecy",
            "NSRequiresCertificateTransparency",
        ):
            if key in policy and not isinstance(policy[key], bool):
                raise ValueError(f"NSExceptionDomains[{domain!r}].{key} must be a Boolean")
        version = policy.get("NSExceptionMinimumTLSVersion", "")
        if not isinstance(version, str):
            raise ValueError(
                f"NSExceptionDomains[{domain!r}].NSExceptionMinimumTLSVersion must be a string"
            )
        ats_exceptions.append(
            {
                "domain": domain,
                "allows_insecure": policy.get("NSExceptionAllowsInsecureHTTPLoads", False),
                "includes_subdomains": policy.get("NSIncludesSubdomains", False),
                "minimum_tls": version,
                "requires_forward_secrecy": policy.get("NSExceptionRequiresForwardSecrecy", True),
                "requires_ct": policy.get("NSRequiresCertificateTransparency", False),
            }
        )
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
        "ats": ats,
        "ats_exceptions": ats_exceptions,
        "url_types": url_types,
    }


def _ats_findings(inventory: dict, evidence: Path) -> list[Finding]:
    ats = inventory["ats"]
    findings: list[Finding] = []

    def add(id_: str, title: str, notes: str, *mastg_refs: str) -> None:
        findings.append(
            Finding(
                id=id_,
                check=_NAME,
                title=title,
                masvs_refs=("MASVS-NETWORK-1",),
                severity="medium",
                status="confirmed",
                evidence=(evidence,),
                notes=f"{notes} This is a static policy setting. Verify actual traffic at runtime.",
                preview="",
                mastg_refs=mastg_refs,
            )
        )

    # On supported iOS releases, presence of any scoped key overrides the global key.
    if ats.get("NSAllowsArbitraryLoads") is True and not any(k in ats for k, _, _ in _SCOPED_ATS):
        add(
            "plist-ats-1",
            "ATS disabled for domains without an explicit exception policy",
            "NSAllowsArbitraryLoads relaxes ATS cleartext and TLS requirements outside "
            "NSExceptionDomains.",
            _CLEARTEXT,
            _WEAK_TLS,
        )
    for key, suffix, scope in _SCOPED_ATS:
        if ats.get(key) is True:
            add(
                f"plist-ats-{suffix}",
                f"ATS allows cleartext for {scope}",
                f"{key} enables a scoped exception, subject to per-domain settings and OS rules.",
                _CLEARTEXT,
            )
    for i, policy in enumerate(inventory["ats_exceptions"], 1):
        domain = policy["domain"]
        setting = f"NSExceptionDomains[{domain!r}]"
        scope = " (including subdomains)" if policy["includes_subdomains"] else ""
        if policy["allows_insecure"]:
            add(
                f"plist-ats-domain-{i}",
                f"ATS exception for {domain} allows cleartext HTTP",
                f"{setting} allows insecure HTTP loads{scope}.",
                _CLEARTEXT,
            )
        weaknesses = []
        version = policy["minimum_tls"]
        if version in ("TLSv1.0", "TLSv1.1"):
            weaknesses.append(f"minimum TLS version is {version}")
        if not policy["requires_forward_secrecy"]:
            weaknesses.append("forward secrecy is optional")
        if weaknesses:
            add(
                f"plist-ats-tls-domain-{i}",
                f"ATS exception for {domain} weakens TLS policy",
                f"{setting}{scope}: {' and '.join(weaknesses)}.",
                _WEAK_TLS,
            )
    return findings


def _run(ctx: CheckContext) -> list[Finding]:
    strings = ctx.binary_strings if ctx.binary_path.is_file() else ()
    findings: list[Finding] = []
    errors = []
    try:
        findings.extend(
            _audit_plist(ctx, ctx.plist_path, "plist/inventory.json", [text for _, text in strings])
        )
    except (OSError, ValueError) as exc:
        errors.append(f"Main app Info.plist: {exc}")
    extensions = (c for c in ctx.bundle_components if c.kind == "extension")
    for i, component in enumerate(extensions, 1):
        if component.plist_path is None:
            continue
        try:
            texts = [text for _, text in extract_strings(component.binary_path.read_bytes())]
            scoped = _audit_plist(
                ctx, component.plist_path, f"plist/extensions/{i}/inventory.json", texts
            )
        except (OSError, ValueError) as exc:
            errors.append(f"{component.archive_path}: {exc}")
            continue
        findings.extend(
            replace(f, id=f"{f.id}-extension-{i}", title=f"{f.title} ({component.archive_path})")
            for f in scoped
        )
    if errors:
        raise CheckIncomplete("; ".join(errors), findings)
    return findings


def _audit_plist(
    ctx: CheckContext, plist_path: Path, inventory_path: str, texts: list[str]
) -> list[Finding]:
    info = plistlib.loads(plist_path.read_bytes())
    if not isinstance(info, dict):
        raise ValueError(f"{plist_path.name} must be a dictionary")
    inv = _inventory(info)
    evidence = Path("evidence") / inventory_path
    ctx.run.artifact(inventory_path).write_text(json.dumps(inv, indent=2, default=str))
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
                evidence=(evidence,),
                notes=notes,
                preview="",
            )
        )
    findings.extend(_ats_findings(inv, evidence))
    # Purpose strings (MASTG-TEST-0360): indicator correlation is heuristic —
    # an absent key stays needs-manual-review; an empty VALUE is a plist fact.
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
                evidence=(evidence,),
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
    masvs_refs=("MASVS-PLATFORM-1", "MASVS-NETWORK-1"),
    requires=frozenset({CAP_IPA}),
    run=_run,
    mastg_refs=(_CLEARTEXT, _WEAK_TLS, "MASTG-TEST-0360"),
)
