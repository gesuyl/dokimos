"""Pure-python Mach-O scan for LC_ENCRYPTION_INFO(_64).cryptid.

No external tools: otool/Xcode must not be a host requirement.
"""

from __future__ import annotations

import plistlib
import struct
from collections.abc import Iterator
from xml.parsers.expat import ExpatError

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = b"\xca\xfe\xba\xbe"
FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"
MH_PIE = 0x200000
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
ARM64_CPUTYPE = 0x0100000C
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18
_MIN_COMMAND_SIZE = {
    LC_ENCRYPTION_INFO: 20,
    LC_ENCRYPTION_INFO_64: 24,
    LC_CODE_SIGNATURE: 16,
    LC_LOAD_DYLIB: 24,
    LC_LOAD_WEAK_DYLIB: 24,
}


def _arm64_slices(data: bytes) -> Iterator[tuple[int | None, bytes]]:
    magic = data[:4]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        yield None, data
        return
    if len(data) < 8:
        raise ValueError("truncated fat Mach-O header")
    layout = ">IIIII" if magic == FAT_MAGIC else ">IIQQII"
    entry_size = struct.calcsize(layout)
    count = struct.unpack_from(">I", data, 4)[0]
    table_end = 8 + count * entry_size
    if table_end > len(data):
        raise ValueError("truncated fat Mach-O architecture table")
    for i in range(count):
        cpu, subtype, offset, size, *_ = struct.unpack_from(layout, data, 8 + i * entry_size)
        if cpu == ARM64_CPUTYPE:
            if offset < table_end or size == 0 or offset + size > len(data):
                raise ValueError("invalid arm64 slice bounds in fat Mach-O")
            yield subtype, data[offset : offset + size]


def _thin_endian(data: bytes) -> str:
    if len(data) < 32:
        raise ValueError("truncated 64-bit Mach-O header")
    magic = struct.unpack_from("<I", data)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64):
        raise ValueError("executable is not a supported 64-bit Mach-O")
    endian = "<" if magic == MH_MAGIC_64 else ">"
    if struct.unpack_from(endian + "I", data, 4)[0] != ARM64_CPUTYPE:
        raise ValueError("Mach-O slice is not arm64")
    return endian


def _load_commands(data: bytes) -> Iterator[tuple[int, bytes]]:
    endian = _thin_endian(data)
    count, size = struct.unpack_from(endian + "II", data, 16)
    offset, end = 32, 32 + size
    if end > len(data) or count > size // 8:
        raise ValueError("invalid Mach-O load command table bounds")
    for _ in range(count):
        if offset + 8 > end:
            raise ValueError("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from(endian + "II", data, offset)
        if cmdsize < _MIN_COMMAND_SIZE.get(cmd, 8) or cmdsize % 8 or offset + cmdsize > end:
            raise ValueError("invalid Mach-O load command size")
        yield cmd, data[offset : offset + cmdsize]
        offset += cmdsize
    if offset != end:
        raise ValueError("Mach-O load command table size does not match its commands")


def validate_macho(data: bytes) -> None:
    """Require at least one readable arm64 slice and well-formed load command tables."""
    found = False
    for _, sl in _arm64_slices(data):
        found = True
        for _ in _load_commands(sl):
            pass
    if not found:
        raise ValueError("fat Mach-O does not contain an arm64 slice")


def parse_cryptid(data: bytes) -> int:
    """Max cryptid across arm64 slices; -1 when no encryption command is readable."""
    result = -1
    try:
        for _, sl in _arm64_slices(data):
            endian = _thin_endian(sl)
            for cmd, raw in _load_commands(sl):
                if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
                    # cryptid is the fifth uint32; the _64 variant adds padding after it.
                    result = max(result, struct.unpack_from(endian + "I", raw, 16)[0])
    except ValueError:
        return -1
    return result


def parse_hardening(binary: bytes) -> dict:
    """PIE from arm64 Mach-O headers and linker symbol hints for canaries and ARC."""
    walked: list[tuple[str, bool]] = []
    try:
        for subtype, sl in _arm64_slices(binary):
            flags = struct.unpack_from(_thin_endian(sl) + "I", sl, 24)[0]
            name = "arm64" if subtype is None else f"arm64:{subtype:#x}"
            walked.append((name, bool(flags & MH_PIE)))
    except ValueError:
        walked = []
    result: dict = {
        "pie": bool(walked) and all(pie for _, pie in walked),
        "stack_canary": b"___stack_chk_fail" in binary,
        "arc": b"_objc_release" in binary,
    }
    if binary[:4] in (FAT_MAGIC, FAT_MAGIC_64):
        result["pie_slices"] = ", ".join(f"{name}: pie={pie}" for name, pie in walked)
    return result


CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0  # big-endian on disk
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171  # big-endian on disk
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7


def _arm64_slice(data: bytes) -> bytes | None:
    try:
        _, sl = next(_arm64_slices(data))
        _thin_endian(sl)
    except (ValueError, StopIteration):
        return None
    return sl


def has_code_signature(binary: bytes) -> bool:
    """Detect an embedded-signature command without validating the signature or signer."""
    return any(
        cmd == LC_CODE_SIGNATURE for _, sl in _arm64_slices(binary) for cmd, _ in _load_commands(sl)
    )


def parse_entitlements(binary: bytes) -> dict | None:
    """Read agreed plist entitlements across arm64 slices; raise on unreviewable signatures."""
    if _arm64_slice(binary) is None:
        return None
    entitlements = [_slice_entitlements(sl) for _, sl in _arm64_slices(binary)]
    first = entitlements[0]
    if any((value is None) != (first is None) or value != first for value in entitlements[1:]):
        raise ValueError("code-signature entitlement plists differ across arm64 slices")
    return first


def _slice_entitlements(sl: bytes) -> dict | None:
    endian = _thin_endian(sl)
    for cmd, raw in _load_commands(sl):
        if cmd != LC_CODE_SIGNATURE:
            continue
        dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
        commands_end = 32 + struct.unpack_from(endian + "I", sl, 20)[0]
        if dataoff < commands_end or datasize < 12 or dataoff + datasize > len(sl):
            raise ValueError("invalid Mach-O code signature bounds")
        signature = memoryview(sl)[dataoff : dataoff + datasize]
        magic, length, count = struct.unpack_from(">III", signature)
        table_end = 12 + 8 * count
        if magic != CSMAGIC_EMBEDDED_SIGNATURE or not table_end <= length <= datasize:
            raise ValueError("invalid embedded code signature table")
        result = None
        der = False
        for i in range(count):
            slot, offset = struct.unpack_from(">II", signature, 12 + 8 * i)
            if offset < table_end or offset + 8 > length:
                raise ValueError("invalid embedded code signature slot offset")
            magic, size = struct.unpack_from(">II", signature, offset)
            if size < 8 or offset + size > length:
                raise ValueError("invalid embedded code signature slot size")
            if slot == CSSLOT_DER_ENTITLEMENTS:
                if der or magic != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
                    raise ValueError("invalid DER entitlement slot")
                der = True
            if slot == CSSLOT_ENTITLEMENTS:
                if result is not None or magic != CSMAGIC_EMBEDDED_ENTITLEMENTS:
                    raise ValueError("invalid entitlement plist slot")
                try:
                    result = plistlib.loads(signature[offset + 8 : offset + size].tobytes())
                except (ValueError, plistlib.InvalidFileException, ExpatError) as exc:
                    raise ValueError("unreadable code-signature entitlement plist") from exc
                if not isinstance(result, dict):
                    raise ValueError("code-signature entitlement plist is not a dictionary")
        if der and result is None:
            raise ValueError("DER-only code-signature entitlements are unsupported")
        return result
    return None


def parse_linked_dylibs(binary: bytes) -> list[str]:
    """LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB install names (linked-libs inventory)."""
    sl = _arm64_slice(binary)
    if sl is None:
        return []
    names: list[str] = []
    for cmd, raw in _load_commands(sl):
        if cmd not in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            continue
        name_off = struct.unpack_from(_thin_endian(sl) + "I", raw, 8)[0]
        end = raw.find(b"\x00", name_off)
        if 0 < name_off < len(raw) and end > name_off:
            names.append(raw[name_off:end].decode(errors="replace"))
    return names
