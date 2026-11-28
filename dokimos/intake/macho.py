"""Pure-python Mach-O scan for LC_ENCRYPTION_INFO(_64).cryptid.

No external tools: otool/Xcode must not be a host requirement.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
MH_PIE = 0x200000
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
ARM64_CPUTYPE = 0x0100000C


def parse_cryptid(data: bytes) -> int:
    """Max cryptid across arm64 slices; -1 if no encryption-info command."""
    if data[:4] == struct.pack(">I", FAT_MAGIC):
        return _fat_cryptid(data)
    return _thin_cryptid(data)


def _fat_cryptid(data: bytes) -> int:
    count = struct.unpack(">I", data[4:8])[0]
    results = [-1]
    for i in range(count):
        off = 8 + 20 * i
        cputype, _, offset, size, _ = struct.unpack(">IIIII", data[off : off + 20])
        if cputype == ARM64_CPUTYPE:
            results.append(_thin_cryptid(data[offset : offset + size]))
    return max(results)


def _thin_cryptid(data: bytes) -> int:
    if len(data) < 32:
        return -1
    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic == MH_MAGIC_64 else (">" if magic == MH_CIGAM_64 else None)
    if endian is None:
        return -1
    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack(endian + "8I", data[:32])
    offset = 32
    end = min(32 + sizeofcmds, len(data))
    cryptid = -1
    for _ in range(ncmds):
        if offset + 8 > end:
            break
        cmd, cmdsize = struct.unpack(endian + "II", data[offset : offset + 8])
        # loader.h: encryption_info_command(_64) is cmd, cmdsize, cryptoff,
        # cryptsize, cryptid[, pad] — cryptid is the 5th uint32 (offset 16);
        # the _64 variant's offset-20 field is padding, NOT cryptid.
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and offset + 20 <= end:
            cryptid = struct.unpack(endian + "I", data[offset + 16 : offset + 20])[0]
            break
        offset += cmdsize
        if cmdsize == 0:
            break
    return cryptid


def parse_hardening(binary: bytes) -> dict:
    """PIE from mach_header flags (per-slice for fat binaries); canary/ARC
    via linker symbol names.

    `pie` is True only when every walked arm64-family slice has PIE; the
    per-slice breakdown lands in `pie_slices` (fat binaries only) and flows
    to evidence/hardening/summary.json untouched. Non-Mach-O input yields
    all-False (callers gate on provenance).
    """
    result: dict = {"pie": False, "stack_canary": False, "arc": False}
    walked: list[tuple[str, bool]] = []
    if binary[:4] == struct.pack(">I", FAT_MAGIC):
        count = struct.unpack(">I", binary[4:8])[0]
        for i in range(count):
            off = 8 + 20 * i
            cputype, cpusubtype, offset, size, _ = struct.unpack(">IIIII", binary[off : off + 20])
            if cputype != ARM64_CPUTYPE:
                continue
            sl = binary[offset : offset + size]
            if len(sl) >= 32 and sl[:4] == struct.pack("<I", MH_MAGIC_64):
                walked.append(
                    (f"arm64:{cpusubtype:#x}", bool(struct.unpack_from("<I", sl, 24)[0] & MH_PIE))
                )
    elif len(binary) >= 32 and binary[:4] == struct.pack("<I", MH_MAGIC_64):
        walked.append(("arm64", bool(struct.unpack_from("<I", binary, 24)[0] & MH_PIE)))
    if walked:
        result["pie"] = all(pie for _, pie in walked)
    if binary[:4] == struct.pack(">I", FAT_MAGIC):
        result["pie_slices"] = ", ".join(f"{name}: pie={pie}" for name, pie in walked)
    result["stack_canary"] = b"___stack_chk_fail" in binary
    result["arc"] = b"_objc_release" in binary
    return result


LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0  # big-endian on disk
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171  # big-endian on disk
CSSLOT_ENTITLEMENTS = 5


def _arm64_slice(data: bytes) -> bytes | None:
    """The (first) arm64 slice of a fat binary, the thin binary itself, or
    None for non-Mach-O input. Same selection rule as _fat_cryptid."""
    if data[:4] == struct.pack(">I", FAT_MAGIC):
        count = struct.unpack(">I", data[4:8])[0]
        for i in range(count):
            off = 8 + 20 * i
            cputype, _, offset, size, _ = struct.unpack(">IIIII", data[off : off + 20])
            if cputype == ARM64_CPUTYPE:
                return data[offset : offset + size]
        return None
    if len(data) >= 32 and data[:4] == struct.pack("<I", MH_MAGIC_64):
        return data
    return None


def _load_commands(sl: bytes) -> Iterator[tuple[int, int, bytes]]:
    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack("<8I", sl[:32])
    offset, end = 32, min(32 + sizeofcmds, len(sl))
    for _ in range(ncmds):
        if offset + 8 > end:
            break
        cmd, cmdsize = struct.unpack("<II", sl[offset : offset + 8])
        yield cmd, offset, sl[offset : min(offset + cmdsize, end)]
        offset += cmdsize
        if cmdsize == 0:
            break


def parse_entitlements(binary: bytes) -> dict | None:
    """App entitlements plist from the code-signature blob, or None when the
    binary has none (unsigned/stripped is normal, not an error)."""
    sl = _arm64_slice(binary)
    if sl is None:
        return None
    import plistlib

    for cmd, off, _raw in _load_commands(sl):
        if cmd != LC_CODE_SIGNATURE or off + 16 > len(sl):
            continue
        dataoff, datasize = struct.unpack("<II", sl[off + 8 : off + 16])
        super_ = sl[dataoff : dataoff + datasize]
        if len(super_) < 12 or struct.unpack(">I", super_[:4])[0] != CSMAGIC_EMBEDDED_SIGNATURE:
            return None
        count = struct.unpack(">I", super_[8:12])[0]
        for i in range(count):
            slot, blob_off = struct.unpack(">II", super_[12 + 8 * i : 20 + 8 * i])
            if slot != CSSLOT_ENTITLEMENTS:
                continue
            blob = super_[blob_off:]
            if len(blob) < 8 or struct.unpack(">I", blob[:4])[0] != CSMAGIC_EMBEDDED_ENTITLEMENTS:
                continue
            length = struct.unpack(">I", blob[4:8])[0]
            try:
                return plistlib.loads(blob[8:length])
            except plistlib.InvalidFileException:
                return None
        return None
    return None


def parse_linked_dylibs(binary: bytes) -> list[str]:
    """LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB install names (linked-libs inventory)."""
    sl = _arm64_slice(binary)
    if sl is None:
        return []
    names: list[str] = []
    for cmd, _off, raw in _load_commands(sl):
        if cmd not in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) or len(raw) < 12:
            continue
        name_off = struct.unpack("<I", raw[8:12])[0]
        end = raw.find(b"\x00", name_off)
        if 0 < name_off < len(raw) and end > name_off:
            names.append(raw[name_off:end].decode(errors="replace"))
    return names
