from __future__ import annotations

from pathlib import Path

from dokimos.config import DokimosConfig
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.provision import ensure_bundle_tier, ensure_host_policy_tier


def test_bundle_tier_ok_when_present(tmp_path: Path) -> None:
    bundle = tmp_path / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    (bundle / "Contents" / "MacOS" / "vphone-cli").write_text("x")
    outcome = ensure_bundle_tier("2.19.0", root=tmp_path, ensure=lambda *a, **k: bundle)
    assert outcome.ok and outcome.tier == "bundle"


def test_host_policy_tier_reports_preflight(tmp_path: Path, monkeypatch) -> None:
    outcome = ensure_host_policy_tier(
        tmp_path / "VPhone.bundle",
        object(),
        arm=lambda *a, **k: "clean preflight",
    )
    assert outcome.ok and "clean" in outcome.detail.lower()


def test_host_policy_tier_fails_when_amfi_stays_blocked(tmp_path: Path) -> None:
    # M2: a still-blocked arm is a diagnosis (ok is False), never a passing row.
    def blocked(*a, **k):
        raise Vphone2Error(
            "AMFI still blocks vphone-vm after arming", diagnosis="AMFI blocked vphone-vm"
        )

    outcome = ensure_host_policy_tier(tmp_path / "VPhone.bundle", object(), arm=blocked)
    assert not outcome.ok and outcome.tier == "host-policy"
    assert "still blocks" in outcome.detail


def test_bundle_tier_reports_a_local_oserror(tmp_path: Path) -> None:
    def boom(*a, **k):
        raise OSError("no space left on device")

    outcome = ensure_bundle_tier("2.19.0", root=tmp_path, ensure=boom)
    assert not outcome.ok and outcome.tier == "bundle"
    assert "no space" in outcome.detail


def test_guest_floor_defaults_to_ios_272_cloudos_272() -> None:
    # The guest kernel must match the restore IPSW: a cloudOS whose guest is
    # 26.4 cannot read iOS 27's LZ4 (decmpfs type-16) files, so the built-in
    # defaults pin the matching 27.2 pairing (24B119 / 24B115).
    cfg = DokimosConfig()
    assert "iPhone17,3_27.2_24B119_Restore.ipsw" in cfg.iphone_source
    assert "b89f64746b914cd641d7d6906c21fbd3a1e932953d7e09ac583c643503bb4056" in cfg.cloudos_source
