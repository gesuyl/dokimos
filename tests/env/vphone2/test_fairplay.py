from __future__ import annotations

import struct

import pytest

from dokimos.env.vphone2.fairplay import (
    FairPlayError,
    apply_decrypted,
    clear_cryptid,
    parse_encryption,
)


def _make_macho(*, cryptoff: int = 0x40, cryptsize: int = 16, cryptid: int = 1) -> bytes:
    cmd = struct.pack("<IIIIII", 0x2C, 24, cryptoff, cryptsize, cryptid, 0)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(cmd), 0x200000, 0)
    pad = bytes(cryptoff - len(header) - len(cmd))
    return header + cmd + pad + (b"\xaa" * cryptsize)


def test_parse_encryption_reads_the_command() -> None:
    info = parse_encryption(_make_macho(cryptoff=0x40, cryptsize=16, cryptid=1))
    assert info is not None
    assert (info.cryptoff, info.cryptsize, info.cryptid, info.command_offset) == (0x40, 16, 1, 32)


def test_parse_encryption_none_for_non_macho() -> None:
    assert parse_encryption(b"not a macho at all") is None


def test_clear_cryptid_zeroes_the_flag() -> None:
    cleared = clear_cryptid(_make_macho(cryptid=1))
    info = parse_encryption(cleared)
    assert info is not None and info.cryptid == 0


def test_apply_decrypted_splices_and_clears() -> None:
    decrypted = b"\xbb" * 16
    out = apply_decrypted(_make_macho(cryptoff=0x40, cryptsize=16), decrypted)
    info = parse_encryption(out)
    assert info is not None and info.cryptid == 0
    assert out[0x40 : 0x40 + 16] == decrypted


def test_apply_decrypted_rejects_a_size_mismatch() -> None:
    with pytest.raises(FairPlayError):
        apply_decrypted(_make_macho(cryptsize=16), b"\xbb" * 8)
