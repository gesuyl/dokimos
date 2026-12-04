# tests/checks/test_secrets.py

import json
from dataclasses import replace
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.secrets import CHECK, scan_secrets
from dokimos.evidence.store import RunStore
from dokimos.intake.extract import BundleComponent

PLANTED = b"DOKIMOS_FX_API_2f8d1c64b09a"
NOISY = b"session-token"  # keyword + length but entropy ~2.9 — must NOT hit


def _ctx(tmp_path, binary: bytes) -> CheckContext:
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
    )


def test_scan_finds_planted_secret_and_skips_low_entropy():
    hits = scan_secrets(b"\x00" + PLANTED + b"\x00" + NOISY + b"\x00")
    assert len(hits) == 1
    hit = hits[0]
    assert hit["run"] == PLANTED.decode()
    assert hit["keyword"] == "api"
    assert hit["entropy"] >= 3.2
    assert len(hit["fingerprint"]) == 12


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


def test_check_emits_manual_review_finding_with_redacted_preview(tmp_path):
    ctx = _ctx(tmp_path, PLANTED)
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.status == "needs-manual-review" and f.severity == "high"
    assert f.check == "hardcoded-secrets" and f.masvs_refs == ("MASVS-CRYPTO-1",)
    assert "DOKIMOS_FX_API" not in f.preview and "<redacted:" in f.preview
    assert f.evidence and (ctx.run.root / f.evidence[0]).is_file()
    hits_json = (ctx.run.root / f.evidence[0]).read_text()
    assert "DOKIMOS_FX_API" not in hits_json  # evidence stores fingerprints, not values
    assert PLANTED.decode() not in hits_json  # prefix-only check would miss a hex-tail leak
    assert PLANTED.decode() not in f.preview


def test_clean_binary_produces_no_findings(tmp_path):
    ctx = _ctx(tmp_path, b"plain words without secrets here")
    assert CHECK.run(ctx) == []


def test_component_secret_hits_retain_identity_and_are_redacted(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, PLANTED)
    binary = ctx.run.artifact("extension")
    binary.write_bytes(b"\x00" + PLANTED + b"\x00")
    archive_path = "Payload/Demo.app/PlugIns/Example.appex/Example"
    ctx = replace(
        ctx, bundle_components=(BundleComponent("extension", archive_path, binary, None),)
    )

    main, bundled = CHECK.run(ctx)
    assert main.id == "secrets-1"
    assert bundled.id != main.id
    assert bundled.status == "needs-manual-review"
    assert archive_path in bundled.notes
    evidence = (ctx.run.root / bundled.evidence[0]).read_text()
    assert PLANTED.decode() not in evidence
    assert PLANTED.decode() not in bundled.preview
    assert [row.get("archive_path") for row in json.loads(evidence)] == [None, archive_path]
