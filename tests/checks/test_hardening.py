# tests/checks/test_hardening.py
import json
import struct
from dataclasses import replace
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.hardening import CHECK
from dokimos.evidence.store import RunStore
from dokimos.intake.extract import BundleComponent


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


HARDENED = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0x200000, 0) + (
    b"___stack_chk_fail\x00_objc_release\x00"
)


def test_hardened_binary_is_clean(tmp_path):
    assert CHECK.run(_ctx(tmp_path, HARDENED)) == []


def test_missing_pie_is_info_finding(tmp_path):
    weak = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0) + (
        b"___stack_chk_fail\x00_objc_release\x00"
    )
    findings = CHECK.run(_ctx(tmp_path, weak))
    assert len(findings) == 1
    assert findings[0].severity == "info" and findings[0].status == "needs-manual-review"
    assert "PIE" in findings[0].title


def test_apple_runtime_components_are_skipped(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, HARDENED)
    runtime = ctx.run.artifact("swift")
    runtime.write_bytes(struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0))
    ctx = replace(
        ctx,
        bundle_components=(
            BundleComponent(
                "dylib",
                "Payload/Demo.app/Frameworks/libswiftCore.dylib",
                runtime,
                None,
            ),
        ),
    )
    assert CHECK.run(ctx) == []


def test_component_hardening_records_symbol_hints_without_a_pie_finding(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, HARDENED)
    binary = ctx.run.artifact("framework")
    binary.write_bytes(struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0))
    archive_path = "Payload/Demo.app/Frameworks/Demo.framework/Demo"
    ctx = replace(
        ctx, bundle_components=(BundleComponent("framework", archive_path, binary, None),)
    )

    findings = CHECK.run(ctx)
    assert {finding.mastg_refs for finding in findings} == {
        ("MASTG-TEST-0229",),
        ("MASTG-TEST-0230",),
    }
    for finding in findings:
        assert finding.status == "needs-manual-review"
        assert archive_path in finding.notes
        assert "marker" in finding.title
    data = json.loads((ctx.run.root / findings[0].evidence[0]).read_text())
    assert data == [{"archive_path": archive_path, "stack_canary": False, "arc": False}]
