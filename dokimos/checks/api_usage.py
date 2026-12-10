"""Find API usage indicators that need manual review."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint, redact
from dokimos.intake.strings import extract_strings
from dokimos.report.model import Finding, Severity

_NAME = "api-usage-scan"
_EVIDENCE = "evidence/api-usage/hits.json"


@dataclass(frozen=True)
class Indicator:
    needle: str
    note: str


BACKUP_EXCLUSION = (Indicator("isExcludedFromBackup", "backup-exclusion API referenced"),)
JAILBREAK = (
    Indicator("/Applications/Cydia.app", "classic jailbreak app path"),
    Indicator("/bin/bash", "shell presence"),
    Indicator("/usr/sbin/sshd", "ssh daemon"),
    Indicator("/etc/apt", "apt package manager"),
    Indicator("/private/var/lib/apt", "apt state"),
    Indicator("/usr/lib/TweakInject", "tweak injection"),
)
ANTI_DEBUG = (
    Indicator("ptrace", "debugger attachment syscall family"),
    Indicator("sysctl", "process introspection"),
    Indicator("task_set_exception_ports", "exception-port anti-debug"),
    Indicator("csops", "code-signing status queries"),
)
WEAK_CRYPTO = (
    Indicator("CC_MD5", "CommonCrypto MD5"),
    Indicator("CC_SHA1", "CommonCrypto SHA1"),
    Indicator("MD5_Init", "OpenSSL-style MD5"),
    Indicator("SHA1_Init", "OpenSSL-style SHA1"),
)

# (key, title, mastg_ref, masvs_ref, severity, indicators)
CATEGORIES: tuple[tuple[str, str, str, str, Severity, tuple[Indicator, ...]], ...] = (
    (
        "backup-exclusion",
        "backup-exclusion API references",
        "MASTG-TEST-0215",
        "MASVS-STORAGE-1",
        "low",
        BACKUP_EXCLUSION,
    ),
    (
        "jailbreak-detection",
        "jailbreak-detection indicators",
        "MASTG-TEST-0240",
        "MASVS-RESILIENCE-1",
        "info",
        JAILBREAK,
    ),
    (
        "anti-debug",
        "anti-debug/anti-tamper indicators",
        "MASTG-TEST-0401",
        "MASVS-RESILIENCE-1",
        "info",
        ANTI_DEBUG,
    ),
    (
        "weak-crypto",
        "weak-crypto symbol references",
        "MASTG-TEST-0211",
        "MASVS-CRYPTO-1",
        "medium",
        WEAK_CRYPTO,
    ),
)


def _scan_strings(strings: Sequence[tuple[int, str]]) -> list[dict]:
    hits: list[dict] = []
    for key, _title, _mastg, _masvs, _sev, indicators in CATEGORIES:
        for indicator in indicators:
            for offset, text in strings:
                if indicator.needle in text:
                    hits.append(
                        {
                            "category": key,
                            "needle": indicator.needle,
                            "offset": offset,
                            "string_fingerprint": fingerprint(text),
                            "masked_context": redact(text),
                        }
                    )
                    break  # first occurrence per needle is enough as a lead
    return hits


def _source_findings(hits: Sequence[dict], archive_path: str | None, suffix: str) -> list[Finding]:
    """One finding per category for a single source (the main binary or a file)."""
    findings: list[Finding] = []
    for key, title, mastg_ref, masvs_ref, severity, _indicators in CATEGORIES:
        rows = [h for h in hits if h["category"] == key]
        if not rows:
            continue
        notes = ", ".join(f"{h['needle']} @ {h['offset']:#x}" for h in rows)
        source = f"Archive member {archive_path}. " if archive_path is not None else ""
        findings.append(
            Finding(
                id=f"api-usage-{key}-{suffix}",
                check=_NAME,
                title=f"{title.capitalize()} ({len(rows)} indicator(s) in the binary)",
                masvs_refs=(masvs_ref,),
                mastg_refs=(mastg_ref,),
                severity=severity,
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE),),
                notes=f"{source}Heuristic indicators for manual review include {notes}.",
                preview="",
            )
        )
    return findings


def _component_findings(hits: Sequence[dict]) -> list[Finding]:
    """Collapse vendored SDK hits into one finding per category.

    Bundled third-party libraries (Parse, Realm, Flurry, ...) each trip the same
    heuristics; reporting them per component buries the app-owned signal. One
    finding per category names the third-party sources instead.
    """
    findings: list[Finding] = []
    for key, title, mastg_ref, masvs_ref, severity, _indicators in CATEGORIES:
        rows = [h for h in hits if h["category"] == key]
        if not rows:
            continue
        paths = sorted({str(h["archive_path"]) for h in rows})
        detail = "; ".join(
            f"{path} (" + ", ".join(h["needle"] for h in rows if h["archive_path"] == path) + ")"
            for path in paths[:6]
        )
        more = f"; +{len(paths) - 6} more" if len(paths) > 6 else ""
        findings.append(
            Finding(
                id=f"api-usage-{key}-components",
                check=_NAME,
                title=(
                    f"{title.capitalize()} ({len(rows)} indicator(s) in "
                    f"{len(paths)} bundled third-party binar{'y' if len(paths) == 1 else 'ies'})"
                ),
                masvs_refs=(masvs_ref,),
                mastg_refs=(mastg_ref,),
                severity=severity,
                status="needs-manual-review",
                evidence=(Path(_EVIDENCE),),
                notes=(
                    f"Third-party bundled binaries reference this API: {detail}{more}. "
                    "Weigh these separately from the app's own code."
                ),
                preview="",
            )
        )
    return findings


def _run(ctx: CheckContext) -> list[Finding]:
    all_hits: list[dict] = []
    findings: list[Finding] = []

    main_hits = _scan_strings(ctx.binary_strings)
    all_hits.extend(main_hits)
    findings.extend(_source_findings(main_hits, None, "1"))

    component_hits: list[dict] = []
    for component in ctx.bundle_components:
        hits = _scan_strings(extract_strings(component.binary_path.read_bytes()))
        for hit in hits:
            hit["archive_path"] = component.archive_path
        component_hits.extend(hits)
    all_hits.extend(component_hits)
    findings.extend(_component_findings(component_hits))

    ctx.run.artifact("api-usage/hits.json").write_text(json.dumps(all_hits, indent=2))
    return findings


CHECK = Check(
    name=_NAME,
    description="categorized indicator scan (backup-exclusion, jailbreak, anti-debug, weak-crypto)",
    masvs_refs=("MASVS-STORAGE-1", "MASVS-RESILIENCE-1", "MASVS-CRYPTO-1"),
    mastg_refs=("MASTG-TEST-0215", "MASTG-TEST-0240", "MASTG-TEST-0401", "MASTG-TEST-0211"),
    requires=frozenset({CAP_IPA}),
    run=_run,
)
