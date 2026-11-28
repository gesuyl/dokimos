# tests/intake/test_macho_hardening.py
import struct

from dokimos.intake.macho import parse_hardening

MH_MAGIC_64 = 0xFEEDFACF
MH_PIE = 0x200000


def _macho(flags: int, extra: bytes = b"") -> bytes:
    return struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 0, 6, 0, 0, flags, 0) + extra


def test_pie_flag_detected():
    assert parse_hardening(_macho(MH_PIE))["pie"] is True
    assert parse_hardening(_macho(0))["pie"] is False


def test_canary_and_arc_from_symbol_names():
    h = parse_hardening(_macho(MH_PIE, b"___stack_chk_fail\x00_objc_release\x00"))
    assert h["stack_canary"] is True and h["arc"] is True
    h2 = parse_hardening(_macho(MH_PIE))
    assert h2["stack_canary"] is False and h2["arc"] is False


def test_non_macho_header_returns_all_false():
    assert parse_hardening(b"MZ\x90\x00garbage") == {
        "pie": False,
        "stack_canary": False,
        "arc": False,
    }


FAT_MAGIC = 0xCAFEBABE
ARM64_CPUTYPE = 0x0100000C


def _fat(slices: list[tuple[int, int]]) -> bytes:
    """Big-endian fat header + arch entries around thin arm64 slices."""
    out = struct.pack(">II", FAT_MAGIC, len(slices))
    offset = 8 + 20 * len(slices)
    entries = b""
    body = b""
    for cpusubtype, flags in slices:
        thin = _macho(flags)
        entries += struct.pack(
            ">IIIII", ARM64_CPUTYPE, cpusubtype, offset + len(body), len(thin), 4
        )
        body += thin
    return out + entries + body


def test_fat_all_slices_pie_is_pie():
    h = parse_hardening(_fat([(0, MH_PIE), (2, MH_PIE)]))
    assert h["pie"] is True
    assert "pie=True" in h["pie_slices"] and h["pie_slices"].count("arm64") == 2


def test_fat_mixed_slices_is_not_pie():
    h = parse_hardening(_fat([(0, MH_PIE), (2, 0)]))
    assert h["pie"] is False
    assert "pie=False" in h["pie_slices"]


def test_thin_binary_has_no_pie_slices_key():
    assert "pie_slices" not in parse_hardening(_macho(MH_PIE))
