# tests/checks/test_keychain.py
import dataclasses
import json
from pathlib import Path
from typing import Any

from dokimos.checks.context import CAP_APP, CAP_APP_LIVE, CAP_IPA, CAP_KEYCHAIN, CheckContext
from dokimos.checks.keychain import CHECK, KEYCHAIN_JS
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.evidence.redact import fingerprint
from dokimos.evidence.store import RunStore

TOKEN = "tok_keychain-fixture-9911aabbccdd"

ALWAYS_ITEM = {
    "service": "com.dokimos.fixture",
    "account": "session-token",
    "accessible": "kSecAttrAccessibleAlways",
    "data_hex": TOKEN.encode().hex(),
}


class FakeRpc:
    """Records the export invoked, returns the scripted rpc result."""

    def __init__(self, result: dict, calls: list[tuple[str, tuple[Any, ...]]]):
        self._result = result
        self._calls = calls
        self.unloaded = False

    def call(self, name: str, *args: Any) -> dict:
        self._calls.append((name, args))
        return self._result

    def unload(self) -> None:
        self.unloaded = True


class FakeFridaSession:
    def __init__(self, result: dict):
        self._result = result
        self.rpc_sources: list[str] = []
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.last_rpc: FakeRpc | None = None
        self.closed = False
        self.close_raises: Exception | None = None

    def rpc(self, js_source: str) -> FakeRpc:
        self.rpc_sources.append(js_source)
        self.last_rpc = FakeRpc(self._result, self.calls)
        return self.last_rpc

    def close(self) -> None:
        if self.close_raises is not None:
            raise self.close_raises
        self.closed = True


class FakeFridaHost:
    """Duck-typed FridaHost: the check only needs attach(name).rpc(js).call()."""

    def __init__(self, result: dict):
        self.session = FakeFridaSession(result)
        self.attached: list[str] = []

    def attach(self, name: str) -> FakeFridaSession:
        self.attached.append(name)
        return self.session


def _ctx(tmp_path: Path, result: dict) -> tuple[CheckContext, FakeFridaHost]:
    binary = tmp_path / "Payload" / "Fixture.app" / "FixtureApp"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"\x00\xfe\xed\xfa\xce")
    frida = FakeFridaHost(result)
    ctx = CheckContext(
        run=RunStore(base_dir=tmp_path / "runs").create("t"),
        ipa_path=tmp_path / "a.ipa",
        binary_path=binary,
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        frida=frida,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN}),
    )
    return ctx, frida


def _items_file(ctx: CheckContext) -> Path:
    return ctx.run.evidence / "keychain" / "items.json"


def test_always_accessible_item_confirms_medium(tmp_path):
    ctx, _ = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM)]})
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.status, f.severity) == ("keychain-1", "confirmed", "medium")
    assert f.masvs_refs == ("MASVS-STORAGE-2",)
    assert "com.dokimos.fixture" in f.notes and "session-token" in f.notes
    assert fingerprint(TOKEN) in f.notes
    assert TOKEN not in f.notes and TOKEN not in f.preview


def test_evidence_holds_fingerprint_not_raw_value(tmp_path):
    ctx, _ = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM)]})
    findings = CHECK.run(ctx)
    raw = _items_file(ctx).read_text()
    assert findings[0].evidence == (Path("evidence/keychain/items.json"),)
    rows = json.loads(raw)
    assert rows == [
        {
            "service": "com.dokimos.fixture",
            "account": "session-token",
            "group": None,
            "accessible": "kSecAttrAccessibleAlways",
            "class": "kSecClassGenericPassword",
            "data_fingerprint": fingerprint(TOKEN),
        }
    ]
    # neither the decoded token nor its hex form may reach the evidence store
    assert TOKEN not in raw and TOKEN.encode().hex() not in raw


def test_two_always_items_numbered_sequentially(tmp_path):
    second = {
        "service": "com.dokimos.fixture",
        "account": "refresh-token",
        "accessible": "kSecAttrAccessibleAlwaysThisDeviceOnly",
        "data_hex": "746f6b5f",
    }
    ctx, _ = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM), second]})
    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["keychain-1", "keychain-2"]
    assert all(f.status == "confirmed" and f.severity == "medium" for f in findings)
    assert fingerprint("tok_") in findings[1].notes


def test_when_unlocked_items_yield_no_findings_evidence_only(tmp_path):
    items = [
        {
            "service": "com.dokimos.fixture",
            "account": "notes",
            "accessible": "kSecAttrAccessibleWhenUnlocked",
            "data_hex": "6e6f7465",
        },
        {
            "service": "other.svc",
            "account": "x",
            "accessible": "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
            "data_hex": None,
        },
    ]
    ctx, _ = _ctx(tmp_path, {"items": items})
    assert CHECK.run(ctx) == []
    rows = json.loads(_items_file(ctx).read_text())
    assert len(rows) == 2
    assert rows[0]["data_fingerprint"] == fingerprint("note")
    assert rows[1]["data_fingerprint"] is None


def test_rpc_error_result_becomes_needs_manual_review(tmp_path):
    ctx, _ = _ctx(tmp_path, {"error": "SecItemCopyMatching status -25300"})
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.status == "needs-manual-review"
    assert f.id == "keychain-enum"
    assert "status -25300" in f.notes
    assert f.masvs_refs == ("MASVS-STORAGE-2",)
    # no items were observed — no evidence writeout claims otherwise
    assert not _items_file(ctx).exists()


def test_shapeless_rpc_result_errors_via_runner_not_clean(tmp_path):
    ctx, _ = _ctx(tmp_path, {"nonsense": True})
    outcomes = run_checks((CHECK,), ctx)
    assert outcomes[0].status == "errored"
    assert "unexpected rpc result shape" in (outcomes[0].reason or "")
    assert not _items_file(ctx).exists()


def test_attaches_by_binary_name_with_flat_export_name(tmp_path):
    ctx, frida = _ctx(tmp_path, {"items": []})
    assert CHECK.run(ctx) == []
    assert frida.attached == ["FixtureApp"]
    assert frida.session.rpc_sources == [KEYCHAIN_JS]
    assert frida.session.calls == [("enumkeychain", ())]
    assert "rpc.exports.enumkeychain" in KEYCHAIN_JS


def test_missing_frida_capability_skips_via_runner(tmp_path):
    ctx, frida = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM)]})
    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA, CAP_APP, CAP_APP_LIVE}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "keychain-protection")
    assert outcome.status == "skipped"
    assert "keychain" in (outcome.reason or "")
    assert frida.attached == []


def test_wire_code_dk_confirms_always(tmp_path):
    item = dict(ALWAYS_ITEM, accessible="dk")
    ctx, _ = _ctx(tmp_path, {"items": [item]})
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    assert findings[0].status == "confirmed"
    assert findings[0].severity == "medium"
    assert "accessible=dk" in findings[0].notes


def test_wire_code_ak_is_when_unlocked_not_a_finding(tmp_path):
    """The inverted-table guard: "ak" is WhenUnlocked's wire code on this
    guest — classifying it as Always would fabricate findings for every
    default-accessibility item."""
    item = dict(ALWAYS_ITEM, accessible="ak")
    ctx, _ = _ctx(tmp_path, {"items": [item]})
    assert CHECK.run(ctx) == []


def test_js_uses_only_frida17_surviving_apis(tmp_path):
    assert "Memory.readPointer" not in KEYCHAIN_JS
    assert "Memory.readU8" not in KEYCHAIN_JS
    assert "ObjC." not in KEYCHAIN_JS
    # The <=16 fallback arm is deleted (pin: frida>=17,<18 — pyproject).
    assert "Module.getExportByName" not in KEYCHAIN_JS
    assert "Module.getGlobalExportByName" in KEYCHAIN_JS
    assert ".readPointer()" in KEYCHAIN_JS
    assert ".readU8()" in KEYCHAIN_JS


def test_js_query_uses_ksecmatchlimit_as_key(tmp_path):
    """Live crash (script1.js:74, access violation): the original query set
    kSecMatchLimitAll as BOTH key and value, so the query ran with the
    default limit=One and SecItemCopyMatching returned a single CFDictionary
    instead of an array — CFArrayGetValueAtIndex then faulted. The key must
    be kSecMatchLimit; the value kSecMatchLimitAll."""
    assert "dictSet(query, kSecMatchLimit, kSecMatchAll);" in KEYCHAIN_JS
    assert "dictSet(query, kSecMatchAll, kSecMatchAll);" not in KEYCHAIN_JS


def test_js_maps_notfound_to_empty_items(tmp_path):
    """Live: pre-login the app's keychain holds nothing and the guest returns
    errSecItemNotFound (-25300) for the match-everything query — a successful
    EMPTY enumeration, not a check failure."""
    assert "status === -25300" in KEYCHAIN_JS


def test_session_torn_down_after_enumeration(tmp_path):
    """Audit P2-7: the check must unload the script and detach the session
    after the observation."""
    ctx, host = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM)]})
    findings = CHECK.run(ctx)
    assert findings, "the Always item is still a confirmed finding"
    assert host.session.last_rpc is not None and host.session.last_rpc.unloaded
    assert host.session.closed


def test_teardown_failure_does_not_error_the_check(tmp_path):
    """A failed unload/detach must never ERRORED an observation that
    succeeded (the guest session dies with the VM anyway)."""
    ctx, host = _ctx(tmp_path, {"items": [dict(ALWAYS_ITEM)]})
    host.session.close_raises = RuntimeError("detach failed")
    findings = CHECK.run(ctx)
    assert findings


def test_guest_source_flags_only_the_apps_items(tmp_path):
    from dokimos.env.vphone2.session import VphoneSession
    from tests.env.vphone2._fakes import FakeRpc as VphoneFakeRpc

    session = VphoneSession(
        VphoneFakeRpc(
            {
                "keychain.list": {
                    "count": 2,
                    "items": [
                        {"class": "genp", "group": "apple", "protection": "dku", "valueSize": 10},
                        {
                            "class": "genp",
                            "group": "com.dokimos.fixture",
                            "protection": "dk",
                            "valueSize": 40,
                        },
                    ],
                }
            }
        )
    )
    ctx = CheckContext(
        run=RunStore(base_dir=tmp_path / "runs").create("t"),
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        guest=session,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN}),
    )
    findings = CHECK.run(ctx)
    assert len(findings) == 1  # the guest's own 'apple' item is scoped out
    assert findings[0].status == "confirmed"
