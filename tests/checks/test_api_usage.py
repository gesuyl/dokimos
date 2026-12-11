import json
from dataclasses import replace
from pathlib import Path

from dokimos.checks.api_usage import CATEGORIES, CHECK
from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.evidence.store import RunStore
from dokimos.intake.extract import BundleComponent

# Needles must sit inside extracted (>=8 char) runs — the extractor's regexes
# drop shorter standalone runs, so "CC_MD5" is planted as "call_CC_MD5".
PLANTED = b"\x00/Applications/Cydia.app\x00/bin/bash\x00call_CC_MD5\x00isExcludedFromBackup\x00"


def _ctx(tmp_path, binary: bytes) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    binp = run.root / "binary" / "App"
    binp.parent.mkdir(parents=True)
    binp.write_bytes(binary)
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=binp,
        plist_path=tmp_path / "p",
        bundle_id="x",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
    )


def test_category_hit_is_needs_manual_review_never_confirmed(tmp_path):
    findings = CHECK.run(_ctx(tmp_path, PLANTED))
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {
        "api-usage-jailbreak-detection-1",
        "api-usage-weak-crypto-1",
        "api-usage-backup-exclusion-1",
    }
    for f in findings:
        assert f.status == "needs-manual-review"
    jb = by_id["api-usage-jailbreak-detection-1"]
    assert "/Applications/Cydia.app" in jb.notes and "/bin/bash" in jb.notes
    assert jb.mastg_refs == ("MASTG-TEST-0240",)
    assert by_id["api-usage-weak-crypto-1"].mastg_refs == ("MASTG-TEST-0211",)
    # per-category MASVS anchors — never a blanket STORAGE-1
    assert jb.masvs_refs == ("MASVS-RESILIENCE-1",)
    assert by_id["api-usage-weak-crypto-1"].masvs_refs == ("MASVS-CRYPTO-1",)
    assert by_id["api-usage-backup-exclusion-1"].masvs_refs == ("MASVS-STORAGE-1",)


def test_evidence_records_hits_with_redacted_context(tmp_path):
    ctx = _ctx(tmp_path, PLANTED)
    CHECK.run(ctx)
    data = json.loads((ctx.run.root / "evidence/api-usage/hits.json").read_text())
    assert any(r["needle"] == "CC_MD5" for r in data)
    assert all("string_fingerprint" in r for r in data)


def test_clean_binary_yields_no_findings(tmp_path):
    assert CHECK.run(_ctx(tmp_path, b"plain words, nothing curated here")) == []


def test_component_api_hits_identify_the_archive_binary(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, b"\x00call_CC_MD5\x00")
    binary = ctx.run.artifact("library")
    binary.write_bytes(b"\x00call_CC_MD5\x00")
    archive_path = "Payload/Demo.app/Frameworks/libExample.dylib"
    ctx = replace(ctx, bundle_components=(BundleComponent("dylib", archive_path, binary, None),))

    main, bundled = CHECK.run(ctx)
    assert main.id == "api-usage-weak-crypto-1"
    assert bundled.id != main.id
    assert bundled.status == "needs-manual-review"
    assert archive_path in bundled.notes
    data = json.loads((ctx.run.root / bundled.evidence[0]).read_text())
    assert [row.get("archive_path") for row in data] == [None, archive_path]
    assert [row["needle"] for row in data] == ["CC_MD5", "CC_MD5"]


def test_components_aggregate_into_one_finding_per_category(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, b"\x00call_CC_MD5\x00")
    first = ctx.run.artifact("l1")
    first.write_bytes(b"\x00call_CC_MD5\x00")
    second = ctx.run.artifact("l2")
    second.write_bytes(b"\x00call_CC_SHA1\x00")
    ctx = replace(
        ctx,
        bundle_components=(
            BundleComponent("dylib", "Payload/Demo.app/Frameworks/A.dylib", first, None),
            BundleComponent("dylib", "Payload/Demo.app/Frameworks/B.dylib", second, None),
        ),
    )
    findings = CHECK.run(ctx)
    bundled = [f for f in findings if f.id == "api-usage-weak-crypto-components"]
    assert len(bundled) == 1
    assert "A.dylib" in bundled[0].notes and "B.dylib" in bundled[0].notes


def test_category_tables_are_curated_constants():
    keys = [c[0] for c in CATEGORIES]
    assert keys == ["backup-exclusion", "jailbreak-detection", "anti-debug", "weak-crypto"]
    refs = {c[0]: c[2] for c in CATEGORIES}
    assert refs["backup-exclusion"] == "MASTG-TEST-0215"
    assert refs["anti-debug"] == "MASTG-TEST-0401"
    masvs = {c[0]: c[3] for c in CATEGORIES}
    assert masvs["backup-exclusion"] == "MASVS-STORAGE-1"
    assert masvs["jailbreak-detection"] == "MASVS-RESILIENCE-1"
    assert masvs["anti-debug"] == "MASVS-RESILIENCE-1"
    assert masvs["weak-crypto"] == "MASVS-CRYPTO-1"
