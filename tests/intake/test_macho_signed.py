# tests/intake/test_macho_signed.py
import plistlib
import struct

import pytest

from dokimos.intake.macho import parse_entitlements, parse_linked_dylibs

MH_MAGIC_64 = 0xFEEDFACF
ARM64_CPUTYPE = 0x0100000C


def _cstr(name: str) -> bytes:
    return name.encode() + b"\x00"


def _signed_macho(
    entitlements: dict | list | None, dylibs: tuple[str, ...] = (), *, der_only: bool = False
) -> bytes:
    payload = plistlib.dumps(entitlements) if entitlements is not None else b""
    cmds = b""
    if entitlements is not None or der_only:
        if der_only:
            slot, magic, payload = 7, 0xFADE7172, b"\x30\x00"
        else:
            slot, magic = 5, 0xFADE7171
        blob = struct.pack(">II", magic, 8 + len(payload)) + payload
        superblob = struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(blob), 1)
        blob_off = len(superblob) + 8
        superblob += struct.pack(">II", slot, blob_off) + blob
        dataoff = 32 + 16  # header + one 16-byte cmd
        sig_cmd = struct.pack("<IIII", 0x1D, 16, dataoff, len(superblob))
        header = struct.pack("<IIIIIIII", MH_MAGIC_64, ARM64_CPUTYPE, 0, 1, 1, 16, 0x200000, 0)
        return header + sig_cmd + superblob
    for name in dylibs:
        name_b = _cstr(name)
        # dylib_command: cmd, cmdsize, lc_str.offset(=24, cmd-relative), timestamp,
        # current_version, compatibility_version; cmdsize folds in the 8-byte
        # alignment padding so load-command walking lands on the next record.
        pad = (8 - (24 + len(name_b)) % 8) % 8
        cmdsize = 24 + len(name_b) + pad
        cmds += struct.pack("<IIIIII", 0x0C, cmdsize, 24, 0, 0, 0) + name_b + b"\x00" * pad
    header = struct.pack(
        "<IIIIIIII", MH_MAGIC_64, ARM64_CPUTYPE, 0, 1, len(dylibs), len(cmds), 0x200000, 0
    )
    return header + cmds


def test_parse_entitlements_reads_plist_from_codesign_blob():
    ents = {"get-task-allow": True, "application-identifier": "TEAM123.com.example.app"}
    assert parse_entitlements(_signed_macho(ents)) == ents


def test_parse_entitlements_unsigned_binary_is_none():
    assert parse_entitlements(_signed_macho(None)) is None
    assert parse_entitlements(b"MZ\x90\x00garbage") is None


def test_parse_linked_dylibs():
    binary = _signed_macho(
        None, dylibs=("/usr/lib/libSystem.B.dylib", "/var/jb/usr/lib/libsubstitute.dylib")
    )
    names = parse_linked_dylibs(binary)
    assert "/usr/lib/libSystem.B.dylib" in names
    assert "/var/jb/usr/lib/libsubstitute.dylib" in names


def test_parse_linked_dylibs_empty():
    assert parse_linked_dylibs(_signed_macho(None)) == []


def test_signature_slot_cannot_point_outside_declared_superblob():
    binary = bytearray(_signed_macho({"get-task-allow": True}))
    signature = 48
    struct.pack_into(">I", binary, signature + 4, 20)
    with pytest.raises(ValueError, match="slot offset"):
        parse_entitlements(bytes(binary))


def test_entitlement_plist_requires_a_dictionary():
    with pytest.raises(ValueError, match="dictionary"):
        parse_entitlements(_signed_macho(["get-task-allow"]))
