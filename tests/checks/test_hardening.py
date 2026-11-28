# tests/checks/test_hardening.py
import struct

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.hardening import CHECK
from dokimos.evidence.store import RunStore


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
