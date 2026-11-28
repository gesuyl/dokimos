import plistlib
import zipfile
from pathlib import Path

from dokimos.host.runner import CommandResult
from dokimos.intake.provenance import inspect_ipa
from tests.intake.test_macho import build_thin

INFO_PLIST = {
    "CFBundleIdentifier": "com.example.demo",
    "CFBundleExecutable": "DemoApp",
}


def make_ipa(tmp_path: Path, *, cryptid: int, profile: bytes | None) -> Path:
    app_dir = tmp_path / "Payload" / "DemoApp.app"
    app_dir.mkdir(parents=True)
    (app_dir / "DemoApp").write_bytes(build_thin(cryptid))
    (app_dir / "Info.plist").write_bytes(plistlib.dumps(INFO_PLIST))
    if profile is not None:
        (app_dir / "embedded.mobileprovision").write_bytes(profile)
    ipa = tmp_path / "Demo.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        for f in app_dir.rglob("*"):
            zf.write(f, f.relative_to(tmp_path))
    return ipa


PROFILE_PLIST = {
    "Name": "iOS Team Provisioning Profile: com.example.demo",
    "TeamName": "Example Inc",
    "ExpirationDate": "2026-12-01T00:00:00Z",
    "ProvisionedDevices": ["udid-1"],
    "Entitlements": {"get-task-allow": True, "beta-reports-active": False},
}


class FakeSecurityRunner:
    """Stands in for `security cms -D`; payload is the plist text it "decodes"."""

    def __init__(self, payload: str | None = None) -> None:
        self.payload = payload if payload is not None else plistlib.dumps(PROFILE_PLIST).decode()

    def run(self, args: list[str], timeout: float | None = None) -> CommandResult:
        assert args[:3] == ["/usr/bin/security", "cms", "-D"]
        return CommandResult(args, 0, self.payload, "")


def test_dev_ipa_classified_supported(tmp_path):
    ipa = make_ipa(tmp_path, cryptid=0, profile=b"fake-cms-blob")
    prov = inspect_ipa(ipa, FakeSecurityRunner())
    assert prov.kind == "dev"
    assert prov.supported is True
    assert prov.bundle_id == "com.example.demo"
    assert prov.profile.team == "Example Inc"


def test_testflight_detected_via_beta_flag(tmp_path):
    beta_plist = {
        **PROFILE_PLIST,
        "Entitlements": {"get-task-allow": False, "beta-reports-active": True},
    }
    ipa = make_ipa(tmp_path, cryptid=0, profile=b"fake-cms-blob")
    prov = inspect_ipa(ipa, FakeSecurityRunner(payload=plistlib.dumps(beta_plist).decode()))
    assert prov.kind == "testflight"
    assert prov.supported is True


def test_appstore_encrypted_rejected_as_unsupported(tmp_path):
    ipa = make_ipa(tmp_path, cryptid=1, profile=None)
    prov = inspect_ipa(ipa, FakeSecurityRunner())
    assert prov.kind == "appstore"
    assert prov.supported is False
    assert "FairPlay-encrypted" in prov.notes


def test_unsigned_ipa_classified_honestly(tmp_path):
    ipa = make_ipa(tmp_path, cryptid=0, profile=None)
    prov = inspect_ipa(ipa, FakeSecurityRunner())
    assert prov.kind == "unsigned"
    assert prov.supported is False
    assert "--allow-unsigned" in prov.notes
