"""Check registry: the only coupling point between pipeline and checks."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from dokimos.checks.context import (
    CAP_APP,
    CAP_APP_LIVE,
    CAP_DRIVE,
    CAP_FRIDA,
    CAP_IPA,
    CAP_MITM,
    CAP_RELAY,
    CAP_SSH,
    CheckContext,
)
from dokimos.report.model import Finding

__all__ = [
    "CAP_IPA",
    "CAP_APP",
    "CAP_APP_LIVE",
    "CAP_DRIVE",
    "CAP_SSH",
    "CAP_FRIDA",
    "CAP_MITM",
    "CAP_RELAY",
    "Check",
    "CHECKS",
]


@dataclass(frozen=True)
class Check:
    name: str
    description: str
    masvs_refs: tuple[str, ...]
    requires: frozenset[str]
    run: Callable[[CheckContext], list[Finding]]
    mastg_refs: tuple[str, ...] = ()


# CHECKS is declared for type checkers and populated LAZILY (PEP 562): the
# check modules import `Check` from this module, so importing them at module
# level here is circular in BOTH orders — entering via a check module would
# re-enter it mid-initialization before its CHECK exists.
CHECKS: tuple[Check, ...]


def __getattr__(name: str) -> Any:
    if name == "CHECKS":
        from dokimos.checks import (
            api_usage,
            cleartext,
            entitlements,
            hardening,
            keychain,
            pasteboard,
            pinning,
            plist_audit,
            secrets,
            sensitive_logging,
            snapshot,
            source_scan,
            storage,
            url_scheme,
        )

        return (
            secrets.CHECK,
            hardening.CHECK,
            plist_audit.CHECK,
            entitlements.CHECK,
            api_usage.CHECK,
            source_scan.CHECK,
            storage.CHECK,
            keychain.CHECK,
            pinning.CHECK,
            cleartext.CHECK,
            sensitive_logging.CHECK,
            pasteboard.CHECK,
            snapshot.CHECK,
            url_scheme.CHECK,
        )
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
