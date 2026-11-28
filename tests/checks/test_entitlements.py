# tests/checks/test_entitlements.py
import json
import plistlib
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dokimos.checks.entitlements as ent_mod
from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.entitlements import CHECK
from dokimos.evidence.store import RunStore
from dokimos.intake.macho import parse_entitlements  # noqa: F401  (reassurance import)
from dokimos.intake.profile import ProfileInfo


def _signed_binary() -> bytes:
    from tests.intake.test_macho_signed import _signed_macho

    return _signed_macho(
        {"get-task-allow": True, "application-identifier": "TEAM.com.dokimos.fixture"}
    )


def _ctx(tmp_path: Path, binary: bytes, with_profile: bool) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    binp = run.root / "binary" / "App"
    binp.parent.mkdir(parents=True)
    binp.write_bytes(binary)
    ipa = tmp_path / "app.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/F.app/Info.plist", plistlib.dumps({}))
        zf.writestr("Payload/F.app/F", b"x")
        if with_profile:
            zf.writestr("Payload/F.app/embedded.mobileprovision", b"CMS-BYTES")
    return CheckContext(
        run=run,
        ipa_path=ipa,
        binary_path=binp,
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
    )


def test_unsigned_binary_no_profile_yields_no_findings_but_writes_evidence(tmp_path):
    ctx = _ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60, with_profile=False)
    findings = CHECK.run(ctx)
    assert findings == []
    evidence = ctx.run.root / "evidence/entitlements/inventory.json"
    assert evidence.is_file()
    data = json.loads(evidence.read_text())
    assert data["entitlements"] is None and data["profile"] is None


def test_debuggable_entitlement_is_confirmed_medium(tmp_path, monkeypatch):
    monkeypatch.setattr(ent_mod, "parse_profile", lambda blob, runner=None: None)
    findings = CHECK.run(_ctx(tmp_path, _signed_binary(), with_profile=False))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-debuggable"].status == "confirmed"
    assert by_id["entitlements-debuggable"].severity == "medium"
    assert by_id["entitlements-debuggable"].mastg_refs == ("MASTG-TEST-0261",)


def test_profile_expiry_and_bundle_mismatch(tmp_path, monkeypatch):
    expired = (datetime.now() - timedelta(days=3)).isoformat()
    monkeypatch.setattr(
        ent_mod,
        "parse_profile",
        lambda blob, runner=None: ProfileInfo(
            name="Old Profile",
            team="TeamX",
            expires_iso=expired,
            get_task_allow=False,
            beta=False,
            provisioned_devices=1,
            application_id="TEAMX.com.other.bundle",
        ),
    )
    findings = CHECK.run(_ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60, with_profile=True))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-profile-expired"].status == "confirmed"
    assert by_id["entitlements-bundle-mismatch"].status == "confirmed"
    assert "com.other.bundle" in by_id["entitlements-bundle-mismatch"].notes


def test_profile_expiry_with_tz_aware_date_confirms(tmp_path, monkeypatch):
    """Real `security cms -D` plists carry tz-aware (UTC) ExpirationDates, so
    expires_iso ends in +00:00; comparing naive-vs-aware must not crash."""
    expired = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    monkeypatch.setattr(
        ent_mod,
        "parse_profile",
        lambda blob, runner=None: ProfileInfo(
            name="Dev Profile",
            team="TeamX",
            expires_iso=expired,
            get_task_allow=False,
            beta=False,
            provisioned_devices=1,
        ),
    )
    findings = CHECK.run(_ctx(tmp_path, b"\xcf\xfa\xed\xfe" + b"\x00" * 60, with_profile=True))
    by_id = {f.id: f for f in findings}
    assert by_id["entitlements-profile-expired"].status == "confirmed"


def test_non_system_dylibs_flagged_in_inventory(tmp_path, monkeypatch):
    monkeypatch.setattr(ent_mod, "parse_profile", lambda blob, runner=None: None)
    from tests.intake.test_macho_signed import _signed_macho

    binary = _signed_macho(
        None, dylibs=("/usr/lib/libSystem.B.dylib", "/var/jb/usr/lib/libweird.dylib")
    )
    findings = CHECK.run(_ctx(tmp_path, binary, with_profile=False))
    inv = next(f for f in findings if f.id == "entitlements-inventory")
    assert "libweird.dylib" in inv.notes and "libSystem" not in inv.notes
