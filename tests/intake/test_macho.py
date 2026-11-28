import struct

from dokimos.intake.macho import parse_cryptid

MH_MAGIC_64 = 0xFEEDFACF
LC_ENCRYPTION_INFO_64 = 0x2C


def build_thin(cryptid: int) -> bytes:
    """Minimal arm64 Mach-O with one LC_ENCRYPTION_INFO_64 load command."""
    # encryption_info_command_64: cmd, cmdsize, cryptoff, cryptsize, cryptid, pad
    # (loader.h) — cryptid is the 5th field; cmdsize 24 includes the pad.
    cmd = struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, 0, 0, cryptid, 0)
    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    header = struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 0, 6, 1, len(cmd), 0, 0)
    return header + cmd


def test_cryptid_detected_on_thin_binary():
    assert parse_cryptid(build_thin(1)) == 1
    assert parse_cryptid(build_thin(0)) == 0


def test_fat_binary_scans_all_slices():
    thin = build_thin(1)
    other = build_thin(0)
    slices = [other, thin]  # fat header picks max cryptid across slices
    fat_archs = b""
    offset = 8 + 20 * len(slices)
    for data in slices:
        fat_archs += struct.pack(">IIIII", 0x0100000C, 0, offset, len(data), 14)
        offset += len(data)
    # fat_header: magic, nfat_arch (8 bytes); arch entries are 20 bytes each
    fat = struct.pack(">II", 0xCAFEBABE, len(slices)) + fat_archs + b"".join(slices)
    assert parse_cryptid(fat) == 1


def test_no_encryption_info_returns_minus_one():
    header = struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 0, 0, 0, 0, 0, 0)
    assert parse_cryptid(header) == -1
