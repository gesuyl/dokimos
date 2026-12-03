"""entitlements-audit: entitlements + provisioning profile + linked-libs
inventory. Deterministic binary/plist facts confirm (plist-audit's evidence
bar); odd signing variants degrade via ERRORED, never silently."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.intake.macho import parse_entitlements, parse_linked_dylibs
from dokimos.report.model import Finding

_NAME = "entitlements-audit"
_EVIDENCE = "evidence/entitlements/inventory.json"
_SYSTEM_PREFIXES = (
    "/usr/lib/",
    "/System/Library/",
    "@rpath/",
    "@executable_path/",
    "@loader_path/",
)


def _run(ctx: CheckContext) -> list[Finding]:
    binary = ctx.binary_data
    entitlements = parse_entitlements(binary)
    profile = ctx.provenance.profile if ctx.provenance is not None else None
    dylibs = parse_linked_dylibs(binary)
    suspicious = [d for d in dylibs if not d.startswith(_SYSTEM_PREFIXES)]
    ctx.run.artifact("entitlements/inventory.json").write_text(
        json.dumps(
            {
                "entitlements": entitlements,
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
                mastg_refs=("MASTG-TEST-0362",),
                severity="info",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes=notes,
                preview="",
            )
        )
    debuggable = bool((entitlements or {}).get("get-task-allow")) or (
        profile is not None and profile.get_task_allow
    )
    if debuggable:
        findings.append(
            Finding(
                id="entitlements-debuggable",
                check=_NAME,
                title="Debuggable build (get-task-allow entitlement present)",
                masvs_refs=("MASVS-RESILIENCE-1",),
                mastg_refs=("MASTG-TEST-0261",),
                severity="medium",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes="get-task-allow observed in the signed entitlements/profile",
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
                        mastg_refs=("MASTG-TEST-0362",),
                        severity="medium",
                        status="confirmed",
                        evidence=(Path(_EVIDENCE),),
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
                mastg_refs=("MASTG-TEST-0362",),
                severity="medium",
                status="confirmed",
                evidence=(Path(_EVIDENCE),),
                notes=f"profile {profile.application_id} vs bundle {ctx.bundle_id}",
                preview="",
            )
        )
    return findings


CHECK = Check(
    name=_NAME,
    description="entitlements, embedded provisioning profile and linked-library inventory",
    masvs_refs=("MASVS-PLATFORM-1", "MASVS-RESILIENCE-1"),
    mastg_refs=("MASTG-TEST-0261", "MASTG-TEST-0362"),
    requires=frozenset({CAP_IPA}),
    run=_run,
)
