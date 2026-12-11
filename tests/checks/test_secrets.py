# tests/checks/test_secrets.py

import json
import zipfile
from dataclasses import replace
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.secrets import CHECK, scan_secrets
from dokimos.evidence.store import RunStore
from dokimos.intake.extract import BundleComponent

PLANTED = b"DOKIMOS_FX_API_2f8d1c64b09a"
NOISY = b"session-token"  # keyword + length but entropy ~2.9 — must NOT hit
GCP_KEY = b"AIza" + b"B" * 35  # high-confidence (gcp-api-key) — pattern tier


def _ctx(tmp_path, binary: bytes, *, archive_app_path: str | None = None) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    (run.root / "binary").mkdir()
    binp = run.root / "binary" / "App"
    binp.write_bytes(b"prefix\x00" + binary + b"\x00suffix")
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=binp,
        plist_path=tmp_path / "p",
        bundle_id="x",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
        archive_app_path=archive_app_path,
    )


def test_scan_finds_planted_secret_and_skips_low_entropy():
    hits = scan_secrets(b"\x00" + PLANTED + b"\x00" + NOISY + b"\x00")
    assert len(hits) == 1
    hit = hits[0]
    assert hit["run"] == PLANTED.decode()
    assert hit["keyword"] == "api"
    assert hit["entropy"] >= 3.2
    assert len(hit["fingerprint"]) == 12
    assert hit["tier"] == "entropy"


def test_scan_finds_utf16_secret():
    utf16 = "DOKIMOS_FX_TOKEN_9f8e7d6c5b4a3928".encode("utf-16-le")
    hits = scan_secrets(b"\x00" + utf16 + b"\x00")
    assert len(hits) == 1 and hits[0]["run"].endswith("9f8e7d6c5b4a3928")


def test_utf16_run_offset_points_at_run_bytes():
    # The candidate run starts partway through the string (char index 10), so a
    # char-index-as-byte-offset bug would mispoint the recorded evidence.
    binary = b"\x00" + "see token=APIKEYabcdef123456".encode("utf-16-le") + b"\x00"
    hits = scan_secrets(binary)
    assert len(hits) == 1
    hit = hits[0]
    offset = hit["offset"]
    assert binary[offset : offset + len(hit["run"]) * 2].decode("utf-16-le") == hit["run"]


def test_entropy_tier_is_one_aggregated_finding_with_redacted_evidence(tmp_path):
    ctx = _ctx(tmp_path, PLANTED)
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.id == "secrets-entropy"
    assert f.status == "needs-manual-review" and f.severity == "high"
    assert f.check == "hardcoded-secrets" and f.masvs_refs == ("MASVS-CRYPTO-1",)
    assert f.evidence and (ctx.run.root / f.evidence[0]).is_file()
    hits_json = (ctx.run.root / f.evidence[0]).read_text()
    assert "DOKIMOS_FX_API" not in hits_json  # evidence stores fingerprints, not values
    assert PLANTED.decode() not in hits_json  # prefix-only check would miss a hex-tail leak
    assert PLANTED.decode() not in f.preview
    rows = json.loads(hits_json)
    assert rows and rows[0]["tier"] == "entropy" and "pattern" in rows[0]


def test_pattern_secret_is_its_own_finding_with_redacted_preview(tmp_path):
    ctx = _ctx(tmp_path, GCP_KEY)
    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["secrets-1"]
    f = findings[0]
    assert "gcp-api-key" in f.title and "gcp-api-key" in f.notes
    assert GCP_KEY.decode() not in f.preview and "<redacted:" in f.preview
    evidence = (ctx.run.root / f.evidence[0]).read_text()
    assert GCP_KEY.decode() not in evidence
    assert json.loads(evidence)[0]["tier"] == "pattern"


def test_clean_binary_produces_no_findings(tmp_path):
    ctx = _ctx(tmp_path, b"plain words without secrets here")
    assert CHECK.run(ctx) == []


def test_component_secret_hits_retain_identity_and_are_redacted(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, PLANTED)
    extension_token = b"DOKIMOS_EXT_TOKEN_7a3f9b2c8e1d0f56"
    binary = ctx.run.artifact("extension")
    binary.write_bytes(b"\x00" + extension_token + b"\x00")
    archive_path = "Payload/Demo.app/PlugIns/Example.appex/Example"
    ctx = replace(
        ctx, bundle_components=(BundleComponent("extension", archive_path, binary, None),)
    )

    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["secrets-entropy"]  # both are entropy tier
    evidence = (ctx.run.root / findings[0].evidence[0]).read_text()
    assert PLANTED.decode() not in evidence
    assert PLANTED.decode() not in findings[0].preview
    values = [row.get("archive_path") for row in json.loads(evidence)]
    assert set(values) == {None, archive_path}


def test_credential_literal_is_flagged(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, b"\x00admin123\x00\x00usrpayload\x00")
    findings = CHECK.run(ctx)
    creds = [f for f in findings if f.id.startswith("secrets-credential")]
    assert len(creds) == 1 and creds[0].severity == "high"
    assert creds[0].status == "needs-manual-review"
    assert "admin123" not in creds[0].preview  # masked in the report


def test_vendor_component_entropy_is_skipped(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, b"nothing here")
    binary = ctx.run.artifact("swiftlib")
    binary.write_bytes(b"\x00" + PLANTED + b"\x00")
    archive_path = "Payload/Demo.app/Frameworks/libswiftCore.dylib"
    ctx = replace(ctx, bundle_components=(BundleComponent("dylib", archive_path, binary, None),))
    assert CHECK.run(ctx) == []


def test_vendor_component_pattern_is_still_scanned(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, b"nothing here")
    binary = ctx.run.artifact("sdk")
    binary.write_bytes(b"\x00" + GCP_KEY + b"\x00")
    archive_path = "Payload/Demo.app/Frameworks/Sdk.framework/Sdk"
    ctx = replace(
        ctx, bundle_components=(BundleComponent("framework", archive_path, binary, None),)
    )
    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["secrets-1"] and "gcp-api-key" in findings[0].title


def test_js_bundle_asset_is_scanned(tmp_path: Path) -> None:
    # A secret that lives only in the JS bundle used to be invisible.
    ipa = tmp_path / "app.ipa"
    member = "Payload/Demo.app/main.jsbundle"
    with zipfile.ZipFile(ipa, "w") as archive:
        archive.writestr(member, b'var cfg={token:"' + GCP_KEY + b'",note:"api key"}')

    ctx = _ctx(tmp_path, b"nothing here", archive_app_path="Payload/Demo.app")
    ctx = replace(ctx, ipa_path=ipa)

    findings = CHECK.run(ctx)
    assert [f.id for f in findings] == ["secrets-1"]
    assert "gcp-api-key" in findings[0].title
    assert member in findings[0].notes
    evidence = json.loads((ctx.run.root / findings[0].evidence[0]).read_text())
    assert any(row.get("archive_path") == member for row in evidence)
