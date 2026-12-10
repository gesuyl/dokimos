"""Find generic-password items stored with Always accessibility."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN, CheckContext
from dokimos.checks.registry import Check
from dokimos.evidence.redact import fingerprint
from dokimos.report.model import Finding

KEYCHAIN_JS = """
// Enumerate generic-password keychain items with attributes + data.
// Modeled on the SecItemCopyMatching approach objection popularized.
// frida 17 removed the legacy Module-level export lookup and the static
// Memory.read* family, and there is no ObjC bridge — only NativePointer
// METHODS and getGlobalExportByName are available in Frida 17. ptrFor
// and result reads use the pointer-method form exclusively. Init is defensive:
// everything in try/catch, failures surface through the export itself so
// the check records an honest needs-manual-review.
let initError = null;
let CFDictCreateMutable, CFDictSetValue, SecItemCopyMatching, CFArrayGetCount;
let CFArrayGetValue, CFDictGetValue, CFDataGetBytePtr, CFDataGetLength;
let CFStringGetCString;
let kCFBoolTrue, kSecMatchLimit, kSecMatchAll, kSecReturnAttrs, kSecReturnData, kSecClass;
let kSecClassGeneric, kSecAttrService, kSecAttrAccount, kSecAttrAccessible, kSecValueData;

try {
    // Frida 17 exposes the global symbol lookup here.
    const exp = Module.getGlobalExportByName.bind(Module);
    function ptrFor(symbol) { return exp(symbol).readPointer(); }
    CFDictCreateMutable = new NativeFunction(exp('CFDictionaryCreateMutable'),
        'pointer', ['pointer', 'long', 'pointer', 'pointer']);
    CFDictSetValue = new NativeFunction(exp('CFDictionarySetValue'),
        'void', ['pointer', 'pointer', 'pointer']);
    SecItemCopyMatching = new NativeFunction(exp('SecItemCopyMatching'),
        'int', ['pointer', 'pointer', 'pointer']);
    CFArrayGetCount = new NativeFunction(exp('CFArrayGetCount'), 'long', ['pointer']);
    CFArrayGetValue = new NativeFunction(exp('CFArrayGetValueAtIndex'),
        'pointer', ['pointer', 'long']);
    CFDictGetValue = new NativeFunction(exp('CFDictionaryGetValue'),
        'pointer', ['pointer', 'pointer']);
    CFDataGetBytePtr = new NativeFunction(exp('CFDataGetBytePtr'), 'pointer', ['pointer']);
    CFDataGetLength = new NativeFunction(exp('CFDataGetLength'), 'long', ['pointer']);
    CFStringGetCString = new NativeFunction(exp('CFStringGetCString'),
        'bool', ['pointer', 'pointer', 'long', 'uint32']);
    kCFBoolTrue = ptrFor('kCFBooleanTrue');
    kSecMatchLimit = ptrFor('kSecMatchLimit');
    kSecMatchAll = ptrFor('kSecMatchLimitAll');
    kSecReturnAttrs = ptrFor('kSecReturnAttributes');
    kSecReturnData = ptrFor('kSecReturnData');
    kSecClass = ptrFor('kSecClass');
    kSecClassGeneric = ptrFor('kSecClassGenericPassword');
    kSecAttrService = ptrFor('kSecAttrService');
    kSecAttrAccount = ptrFor('kSecAttrAccount');
    kSecAttrAccessible = ptrFor('kSecAttrAccessible');
    kSecValueData = ptrFor('kSecValueData');
} catch (e) {
    initError = 'keychain JS init failed: ' + e;
}

// Read CFString data through Core Foundation when the Frida Objective-C bridge is unavailable.
const _CF_UTF8 = 0x08000100;
function cfStrToJs(cf) {
    if (cf.isNull()) return null;
    // Guard the read: CFStringGetCString can make CoreFoundation abort on a
    // non-CFString value (an item's account/service can legitimately be a
    // CFData on some apps). Frida turns that abort into a catchable error, so a
    // single odd attribute degrades instead of killing the whole enumeration.
    try {
        const cap = 1024;
        const buf = Memory.alloc(cap);
        if (CFStringGetCString(cf, buf, cap, _CF_UTF8)) return buf.readCString();
    } catch (e) { /* not a CFString */ }
    // Not a string — try a CFData (a binary account blob) and return a hex
    // preview rather than dropping it to null.
    try {
        const len = CFDataGetLength(cf);
        if (len > 0 && len <= 4096) {
            const bytes = CFDataGetBytePtr(cf);
            let s = '0x';
            for (let b = 0; b < len; b++) s += ('0' + bytes.add(b).readU8().toString(16)).slice(-2);
            return s;
        }
    } catch (e) { /* not data either */ }
    return null;
}

function dictSet(dict, key, value) { CFDictSetValue(dict, key, value); }

rpc.exports.enumkeychain = function () {
    if (initError !== null) return { error: initError };
    const query = CFDictCreateMutable(NULL, 0, NULL, NULL);
    dictSet(query, kSecClass, kSecClassGeneric);
    dictSet(query, kSecMatchLimit, kSecMatchAll);
    dictSet(query, kSecReturnAttrs, kCFBoolTrue);
    dictSet(query, kSecReturnData, kCFBoolTrue);
    const out = Memory.alloc(Process.pointerSize);
    const status = SecItemCopyMatching(query, out, NULL);
    // A match-all query returns errSecItemNotFound when the inventory is empty.
    if (status === -25300) return { items: [] };
    if (status !== 0) return { error: 'SecItemCopyMatching status ' + status };
    const results = out.readPointer();
    const count = CFArrayGetCount(results);
    const items = [];
    for (let i = 0; i < count; i++) {
        const d = CFArrayGetValue(results, i);
        const data = CFDictGetValue(d, kSecValueData);
        let hex = null;
        if (!data.isNull()) {
            const len = CFDataGetLength(data);
            const bytes = CFDataGetBytePtr(data);
            let s = '';
            for (let b = 0; b < len && b < 4096; b++) {
                s += ('0' + bytes.add(b).readU8().toString(16)).slice(-2);
            }
            hex = s;
        }
        items.push({
            service: cfStrToJs(CFDictGetValue(d, kSecAttrService)),
            account: cfStrToJs(CFDictGetValue(d, kSecAttrAccount)),
            accessible: cfStrToJs(CFDictGetValue(d, kSecAttrAccessible)),
            data_hex: hex,
        });
    }
    return { items: items };
};
"""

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


def _error_finding(error: str) -> Finding:
    return Finding(
        id="keychain-enum",
        check=_NAME,
        title="Keychain enumeration failed",
        masvs_refs=("MASVS-STORAGE-2",),
        severity="info",
        status="needs-manual-review",
        evidence=(),
        notes=(
            f"rpc enumkeychain returned error: {error} — accessibility classes "
            "were not observed; retry or inspect SecItemCopyMatching on the guest"
        ),
        preview="",
    )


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
    if ctx.guest is not None:
        items: list[Any] = _guest_items(ctx)
    else:
        host = ctx.frida
        if host is None:
            # Invariant: requires includes CAP_KEYCHAIN, so the runner only
            # reaches here with a live source. A violation is an environment fault.
            raise RuntimeError("keychain-protection: no keychain source (frida or 2.x guest)")
        session = host.attach(ctx.binary_path.name)
        rpc = session.rpc(KEYCHAIN_JS)
        try:
            result: Any = rpc.call("enumkeychain")
        finally:
            # Teardown degrades silently: a failed unload/detach must never
            # ERRORED an observation that succeeded (the guest session dies with
            # the VM anyway — this is hygiene for a future attach mode).
            with contextlib.suppress(Exception):
                rpc.unload()
            with contextlib.suppress(Exception):
                session.close()

        if isinstance(result, dict) and result.get("error") is not None:
            return [_error_finding(str(result["error"]))]
        if not (isinstance(result, dict) and isinstance(result.get("items"), list)):
            # A shapeless result must not read as "the keychain is empty" —
            # raise so the runner records ERRORED (AGENTS.md: never silently drop).
            raise RuntimeError(
                "keychain-protection: unexpected rpc result shape "
                f"({type(result).__name__}) from enumkeychain"
            )
        items = result["items"]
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
