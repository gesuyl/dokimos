"""Inventory code-signature entitlements, the main profile, and linked libraries."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.macho import parse_entitlements, parse_linked_dylibs
from dokimos.intake.profile import ProfileInfo
from dokimos.report.model import Finding

_NAME = "entitlements-audit"
_DEBUGGING = "MASTG-TEST-0261"
_CAPABILITIES = "MASTG-TEST-0362"
_SIGNING_KEYS = {
    "application-identifier",
    "com.apple.developer.team-identifier",
    "beta-reports-active",
    "get-task-allow",
}
_SYSTEM_PREFIXES = (
    "/usr/lib/",
    "/System/Library/",
    "@rpath/",
    "@executable_path/",
    "@loader_path/",
)


def _run(ctx: CheckContext) -> list[Finding]:
    profile = ctx.provenance.profile if ctx.provenance is not None else None
    findings = _audit_binary(ctx, ctx.binary_data, "entitlements/inventory.json", profile)
    extensions = (c for c in ctx.bundle_components if c.kind == "extension")
    for i, component in enumerate(extensions, 1):
        scoped = _audit_binary(
            ctx, component.binary_path.read_bytes(), f"entitlements/extensions/{i}/inventory.json"
        )
        findings.extend(
            replace(f, id=f"{f.id}-extension-{i}", title=f"{f.title} ({component.archive_path})")
            for f in scoped
        )
    return findings


def _audit_binary(
    ctx: CheckContext, binary: bytes, inventory_path: str, profile: ProfileInfo | None = None
) -> list[Finding]:
    evidence = Path("evidence") / inventory_path
    issue = None
    try:
        entitlements = parse_entitlements(binary)
    except ValueError as exc:
        entitlements = None
        issue = str(exc)
    dylibs = parse_linked_dylibs(binary)
    suspicious = [d for d in dylibs if not d.startswith(_SYSTEM_PREFIXES)]
    ctx.run.artifact(inventory_path).write_text(
        json.dumps(
            {
                "entitlements": entitlements,
                "entitlements_issue": issue,
                "profile": profile,
                "linked_dylibs": dylibs,
                "non_system_dylibs": suspicious,
            },
            indent=2,
            default=str,
        )
    )
    findings: list[Finding] = []
    if entitlements or profile or suspicious:
        notes = "; ".join(
            [f"entitlement:{k}" for k in sorted(entitlements or {})]
            + (
                [f"profile:{profile.name}/{profile.team} expires {profile.expires_iso}"]
                if profile
                else []
            )
            + [f"dylib:{d}" for d in suspicious]
        )
        findings.append(
            Finding(
                id="entitlements-inventory",
                check=_NAME,
                title="Entitlements, profile & linked-library inventory",
                masvs_refs=("MASVS-PLATFORM-1",),
                severity="info",
                status="confirmed",
                evidence=(evidence,),
                notes=notes,
                preview="",
            )
        )
    declared = sorted(k for k, v in (entitlements or {}).items() if k not in _SIGNING_KEYS and v)
    if declared:
        findings.append(
            Finding(
                id="entitlements-capability-review",
                check=_NAME,
                title="Review signed capability entitlements against app functionality",
                masvs_refs=("MASVS-PRIVACY-1",),
                mastg_refs=(_CAPABILITIES,),
                severity="info",
                status="needs-manual-review",
                evidence=(evidence,),
                notes=f"Review {', '.join(declared)} alongside the related APIs and visible app "
                "features to determine whether the capabilities are justified.",
                preview="",
            )
        )
    if issue is not None:
        findings.append(
            Finding(
                id="entitlements-unreviewed",
                check=_NAME,
                title="Code-signature entitlements need manual inspection",
                masvs_refs=("MASVS-RESILIENCE-1", "MASVS-PRIVACY-1"),
                mastg_refs=(_DEBUGGING, _CAPABILITIES),
                severity="info",
                status="needs-manual-review",
                evidence=(evidence,),
                notes=issue,
                preview="",
            )
        )
    signed_debug = (entitlements or {}).get("get-task-allow") is True
    if signed_debug or (profile is not None and profile.get_task_allow):
        findings.append(
            Finding(
                id="entitlements-debuggable",
                check=_NAME,
                title=(
                    "Debuggable build (signed get-task-allow entitlement)"
                    if signed_debug
                    else "Provisioning profile permits get-task-allow"
                ),
                masvs_refs=("MASVS-RESILIENCE-1",),
                mastg_refs=(_DEBUGGING,),
                severity="medium",
                status="confirmed" if signed_debug else "needs-manual-review",
                evidence=(evidence,),
                notes=(
                    "get-task-allow is true in the executable's packaged code-signature plist."
                    if signed_debug
                    else "The profile authorizes get-task-allow. Review the signed entitlements "
                    "to establish whether the executable claims it."
                ),
                preview="",
            )
        )
    if profile is not None and profile.expires_iso:
        # Real `security cms -D` plists yield tz-aware (UTC) ExpirationDates,
        # so compare within the profile's own zone — naive-vs-aware raises.
        try:
            expires = datetime.fromisoformat(profile.expires_iso)
        except ValueError:
            expires = None
        if expires is not None:
            now = datetime.now(expires.tzinfo) if expires.tzinfo else datetime.now()
            if expires < now:
                findings.append(
                    Finding(
                        id="entitlements-profile-expired",
                        check=_NAME,
                        title=f"Provisioning profile expired ({profile.expires_iso})",
                        masvs_refs=("MASVS-PLATFORM-1",),
                        severity="medium",
                        status="confirmed",
                        evidence=(evidence,),
                        notes=f"profile {profile.name} expired",
                        preview="",
                    )
                )
    if profile is not None and profile.matches_bundle_id(ctx.bundle_id) is False:
        findings.append(
            Finding(
                id="entitlements-bundle-mismatch",
                check=_NAME,
                title="Profile bundle identifier does not match the app",
                masvs_refs=("MASVS-PLATFORM-1",),
                severity="medium",
                status="confirmed",
                evidence=(evidence,),
                notes=f"profile {profile.application_id} vs bundle {ctx.bundle_id}",
                preview="",
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="entitlements, embedded provisioning profile and linked-library inventory",
    masvs_refs=("MASVS-PLATFORM-1", "MASVS-RESILIENCE-1", "MASVS-PRIVACY-1"),
    mastg_refs=(_DEBUGGING, _CAPABILITIES),
    requires=frozenset({CAP_IPA}),
    run=_run,
)
