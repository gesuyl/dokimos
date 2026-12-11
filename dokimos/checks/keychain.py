"""Find generic-password items stored with Always accessibility."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint
from dokimos.report.model import Finding

_ALWAYS_CLASSES = frozenset(
    {
        "kSecAttrAccessibleAlways",
        "kSecAttrAccessibleAlwaysThisDeviceOnly",
        # SecItemCopyMatching can return serialized accessibility codes or constant names.
        "dk",
        "dku",
    }
)
# Sole class the JS query enumerates, so every returned row is of this class.
_ITEM_CLASS = "kSecClassGenericPassword"
_NAME = "keychain-protection"
_EVIDENCE_REL = "evidence/keychain/items.json"


def _value_fingerprint(data_hex: str | None) -> str | None:
    """Fingerprint of the decoded value; None when the item carries no data."""
    if not data_hex:
        return None
    return fingerprint(bytes.fromhex(data_hex).decode("utf-8", errors="replace"))


def _label(value: Any) -> str:
    return value if isinstance(value, str) else "unknown"


def _guest_items(ctx: CheckContext) -> list[dict[str, Any]]:
    """2.x: keychain rows via ``keychain.list``, scoped to the app's access group.

    The database view exposes the accessibility code in ``protection``
    (``dk``/``dku`` = always) -- the same values Frida's ``SecItemCopyMatching``
    returned as ``kSecAttrAccessible*``. Scoping to the bundle id keeps the
    guest's own (Apple) items out of the findings.
    """
    from dokimos.env.vphone2 import keychain_items

    session = ctx.guest
    if session is None:
        return []
    bundle = ctx.bundle_id or ""
    items: list[dict[str, Any]] = []
    for row in keychain_items(session):
        group = str(row.get("group") or row.get("accessGroup") or "")
        if bundle and bundle not in group:
            continue
        items.append(
            {
                "service": None,
                "account": None,
                "accessible": row.get("protection"),
                "data_hex": None,
                # The 2.x DB view has no service/account, so carry the access
                # group so the finding names *something* about the item.
                "group": group or None,
            }
        )
    return items


def _run(ctx: CheckContext) -> list[Finding]:
    if ctx.guest is None:
        # requires includes CAP_KEYCHAIN, which only the 2.x guest supplies; a
        # violation is an environment fault, not a finding.
        raise RuntimeError("keychain-protection: no vphone 2.x guest in context")
    items: list[Any] = _guest_items(ctx)
    rows: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for item in items:
        accessible = item.get("accessible")
        fp = _value_fingerprint(item.get("data_hex"))
        group = item.get("group")
        rows.append(
            {
                "service": item.get("service"),
                "account": item.get("account"),
                "group": group,
                "accessible": accessible,
                "class": _ITEM_CLASS,
                "data_fingerprint": fp,
            }
        )
        if not isinstance(accessible, str) or accessible not in _ALWAYS_CLASSES:
            continue  # summarized in evidence only
        value_note = f"value fingerprint {fp}" if fp else "no value data returned"
        # Name the item by service[account] when the source has them, else by
        # access group (the 2.x DB view exposes only the group).
        identity = f"{_label(item.get('service'))}[{_label(item.get('account'))}]"
        if item.get("service") is None and group:
            identity = f"group {group}"
        findings.append(
            Finding(
                id=f"keychain-{len(findings) + 1}",
                check=_NAME,
                title=f"Keychain item always accessible: {identity}",
                masvs_refs=("MASVS-STORAGE-2",),
                severity="medium",
                status="confirmed",
                evidence=(Path(_EVIDENCE_REL),),
                notes=(
                    f"{_ITEM_CLASS} service={_label(item.get('service'))} "
                    f"account={_label(item.get('account'))} group={group or 'unknown'} "
                    f"accessible={accessible} — readable regardless of device lock state; "
                    f"{value_note}"
                )
                + (f" {ctx.drive_note}" if ctx.drive_note else ""),
                preview=(f"{identity} accessible={accessible} fingerprint={fp or 'none'}"),
            )
        )

    ctx.run.artifact("keychain/items.json").write_text(json.dumps(rows, indent=2))
    return findings


CHECK = Check(
    name=_NAME,
    description="Keychain generic-password item accessibility audit",
    masvs_refs=("MASVS-STORAGE-2",),
    requires=frozenset({CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN}),
    run=_run,
)
