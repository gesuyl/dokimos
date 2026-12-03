# tests/checks/test_entitlements.py
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.entitlements import CHECK
from dokimos.evidence.store import RunStore
from dokimos.intake.profile import ProfileInfo
from dokimos.intake.provenance import Provenance


def _signed_binary() -> bytes:
    from tests.intake.test_macho_signed import _signed_macho

    return _signed_macho(
        {"get-task-allow": True, "application-identifier": "TEAM.com.dokimos.fixture"}
    )


def _ctx(tmp_path: Path, binary: bytes, profile: ProfileInfo | None = None) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    binp = run.root / "binary" / "App"
    binp.parent.mkdir(parents=True)
    binp.write_bytes(binary)
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "app.ipa",
        binary_path=binp,
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=Provenance(
            "dev" if profile else "unsigned", 0, "com.dokimos.fixture", profile, ""
        ),
        capabilities=frozenset({CAP_IPA}),
    )


def test_unsigned_binary_no_profile_yields_no_findings_but_writes_evidence(tmp_path):
    ctx = _ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60)
    findings = CHECK.run(ctx)
    assert findings == []
    evidence = ctx.run.root / "evidence/entitlements/inventory.json"
    assert evidence.is_file()
    data = json.loads(evidence.read_text())
    assert data["entitlements"] is None and data["profile"] is None


def test_debuggable_entitlement_is_confirmed_medium(tmp_path):
    findings = CHECK.run(_ctx(tmp_path, _signed_binary()))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-debuggable"].status == "confirmed"
    assert by_id["entitlements-debuggable"].severity == "medium"
    assert by_id["entitlements-debuggable"].mastg_refs == ("MASTG-TEST-0261",)


def test_profile_expiry_and_bundle_mismatch(tmp_path):
    expired = (datetime.now() - timedelta(days=3)).isoformat()
    profile = ProfileInfo(
        name="Old Profile",
        team="TeamX",
        expires_iso=expired,
        get_task_allow=False,
        beta=False,
        provisioned_devices=1,
        application_id="TEAMX.com.other.bundle",
    )
    findings = CHECK.run(_ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60, profile=profile))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-profile-expired"].status == "confirmed"
    assert by_id["entitlements-bundle-mismatch"].status == "confirmed"
    assert "com.other.bundle" in by_id["entitlements-bundle-mismatch"].notes


def test_profile_expiry_with_tz_aware_date_confirms(tmp_path):
    """Real `security cms -D` plists carry tz-aware (UTC) ExpirationDates, so
    expires_iso ends in +00:00; comparing naive-vs-aware must not crash."""
    expired = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    profile = ProfileInfo(
        name="Dev Profile",
        team="TeamX",
        expires_iso=expired,
        get_task_allow=False,
        beta=False,
        provisioned_devices=1,
    )
    findings = CHECK.run(_ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60, profile=profile))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-profile-expired"].status == "confirmed"


def test_non_system_dylibs_flagged_in_inventory(tmp_path):
    from tests.intake.test_macho_signed import _signed_macho

    binary = _signed_macho(
        None, dylibs=("/usr/lib/libSystem.B.dylib", "/var/jb/usr/lib/libweird.dylib")
    )
    findings = CHECK.run(_ctx(tmp_path, binary))
    inv = next(f for f in findings if f.id == "entitlements-inventory")
    assert "libweird.dylib" in inv.notes and "libSystem" not in inv.notes


@pytest.mark.parametrize(
    ("app_id", "mismatch"),
    [
        ("TEAM.com.dokimos.fixture", False),
        ("TEAM.com.dokimos.*", False),
        ("TEAM.*", False),
        ("TEAM.com.other.*", True),
        ("TEAM.com.other.fixture", True),
    ],
)
def test_profile_app_id_matches_the_complete_bundle_id(tmp_path, app_id, mismatch):
    profile = ProfileInfo("Dev", "Example", None, True, False, 1, app_id)
    ctx = _ctx(tmp_path, _signed_binary(), profile=profile)

    findings = CHECK.run(ctx)
    assert ("entitlements-bundle-mismatch" in {f.id for f in findings}) == mismatch
    assert "entitlements-inventory" in {f.id for f in findings}
