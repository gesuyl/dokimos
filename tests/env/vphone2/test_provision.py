from __future__ import annotations

from pathlib import Path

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


def test_bundle_tier_reports_a_local_oserror(tmp_path: Path) -> None:
    def boom(*a, **k):
        raise OSError("no space left on device")

    outcome = ensure_bundle_tier("2.19.0", root=tmp_path, ensure=boom)
    assert not outcome.ok and outcome.tier == "bundle"
    assert "no space" in outcome.detail
