# tests/checks/test_keychain.py
import dataclasses
import json
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_APP_LIVE, CAP_IPA, CAP_KEYCHAIN, CheckContext
from dokimos.checks.keychain import CHECK
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.env.vphone2.session import VphoneSession
from dokimos.evidence.store import RunStore
from tests.env.vphone2._fakes import FakeRpc

# The 2.x keychain DB view exposes class/group/protection/valueSize — no
# service, account, or value data.
ALWAYS_ITEM = {
    "class": "genp",
    "group": "com.dokimos.fixture",
    "protection": "dku",
    "valueSize": 40,
}


def _ctx(tmp_path: Path, items: list[dict]) -> CheckContext:
    session = VphoneSession(FakeRpc({"keychain.list": {"count": len(items), "items": items}}))
    return CheckContext(
        run=RunStore(base_dir=tmp_path / "runs").create("t"),
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        guest=session,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_APP_LIVE, CAP_KEYCHAIN}),
    )


def _items_file(ctx: CheckContext) -> Path:
    return ctx.run.evidence / "keychain" / "items.json"


def test_always_accessible_item_confirms_medium(tmp_path):
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM)])
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.status, f.severity) == ("keychain-1", "confirmed", "medium")
    assert f.masvs_refs == ("MASVS-STORAGE-2",)
    # the 2.x view has no service/account, so the item is named by access group
    assert "group com.dokimos.fixture" in f.title
    assert "accessible=dku" in f.notes


def test_evidence_records_group_not_value(tmp_path):
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM)])
    findings = CHECK.run(ctx)
    assert findings[0].evidence == (Path("evidence/keychain/items.json"),)
    rows = json.loads(_items_file(ctx).read_text())
    assert rows == [
        {
            "service": None,
            "account": None,
            "group": "com.dokimos.fixture",
            "accessible": "dku",
            "class": "kSecClassGenericPassword",
            "data_fingerprint": None,
        }
    ]


def test_two_always_items_numbered_sequentially(tmp_path):
    second = {
        "class": "genp",
        "group": "com.dokimos.fixture",
        "protection": "dk",
        "valueSize": 12,
    }
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM), second])
    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["keychain-1", "keychain-2"]
    assert all(f.status == "confirmed" and f.severity == "medium" for f in findings)


def test_when_unlocked_items_yield_no_findings_evidence_only(tmp_path):
    items = [
        {"class": "genp", "group": "com.dokimos.fixture", "protection": "ak", "valueSize": 5},
        {"class": "genp", "group": "com.dokimos.fixture", "protection": "aku", "valueSize": 5},
    ]
    ctx = _ctx(tmp_path, items)
    assert CHECK.run(ctx) == []
    rows = json.loads(_items_file(ctx).read_text())
    assert [r["accessible"] for r in rows] == ["ak", "aku"]


def test_wire_code_dk_confirms_always(tmp_path):
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM, protection="dk")])
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    assert findings[0].status == "confirmed" and findings[0].severity == "medium"
    assert "accessible=dk" in findings[0].notes


def test_wire_code_ak_is_when_unlocked_not_a_finding(tmp_path):
    """The inverted-table guard: "ak" is WhenUnlocked's wire code on this
    guest — classifying it as Always would fabricate findings for every
    default-accessibility item."""
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM, protection="ak")])
    assert CHECK.run(ctx) == []


def test_missing_keychain_capability_skips_via_runner(tmp_path):
    ctx = _ctx(tmp_path, [dict(ALWAYS_ITEM)])
    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA, CAP_APP, CAP_APP_LIVE}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "keychain-protection")
    assert outcome.status == "skipped"
    assert "keychain" in (outcome.reason or "")


def test_guest_source_flags_only_the_apps_items(tmp_path):
    session = VphoneSession(
        FakeRpc(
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
