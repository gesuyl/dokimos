"""FairPlay (App Store) decryption via the running process.

An App Store binary is FairPlay-encrypted: its ``__TEXT`` is ciphertext on disk
and ``LC_ENCRYPTION_INFO_64.cryptid == 1``. The classic jailbroken route is:
launch the app (iOS decrypts the pages into memory), read the encrypted range
from the process, splice it into the Mach-O, and clear ``cryptid`` — then the
static checks can read real code.

The Mach-O parsing + splice here is unit-tested; the live memory read needs an
encrypted app to exercise.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
_MH_MAGIC_64 = 0xFEEDFACF
_MH_MAGIC_32 = 0xFEEDFACE


class FairPlayError(Exception):
    def __init__(self, message: str, *, diagnosis: str) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class Encryption:
    cryptoff: int  # file offset of the encrypted range (within the Mach-O)
    cryptsize: int
    cryptid: int
    command_offset: int  # file offset of the LC_ENCRYPTION_INFO(_64) command


def parse_encryption(macho: bytes) -> Encryption | None:
    """The encryption command of a thin (non-fat) Mach-O, or None."""
    if len(macho) < 32:
        return None
    magic = struct.unpack_from("<I", macho, 0)[0]
    if magic not in (_MH_MAGIC_64, _MH_MAGIC_32):
        return None
    is64 = magic == _MH_MAGIC_64
    ncmds = struct.unpack_from("<I", macho, 16)[0]
    offset = 32 if is64 else 28
    for _ in range(ncmds):
        if offset + 8 > len(macho):
            return None
        cmd, cmdsize = struct.unpack_from("<II", macho, offset)
        wanted = LC_ENCRYPTION_INFO_64 if is64 else LC_ENCRYPTION_INFO
        if cmd == wanted:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", macho, offset + 8)
            return Encryption(cryptoff, cryptsize, cryptid, offset)
        if cmdsize == 0:
            return None
        offset += cmdsize
    return None


def clear_cryptid(macho: bytes) -> bytes:
    """Return a copy with the encryption command's ``cryptid`` set to 0."""
    info = parse_encryption(macho)
    if info is None:
        return macho
    data = bytearray(macho)
    struct.pack_into("<I", data, info.command_offset + 16, 0)
    return bytes(data)


def apply_decrypted(macho: bytes, decrypted: bytes) -> bytes:
    """Splice a decrypted ``cryptsize``-byte range into the Mach-O and clear cryptid."""
    info = parse_encryption(macho)
    if info is None:
        raise FairPlayError(
            "no LC_ENCRYPTION_INFO command in the Mach-O",
            diagnosis="the binary is not a thin encrypted arm64 Mach-O",
        )
    if len(decrypted) != info.cryptsize:
        raise FairPlayError(
            f"decrypted range is {len(decrypted)} bytes, expected {info.cryptsize}",
            diagnosis="the memory dump did not match the crypt size; re-dump",
        )
    data = bytearray(macho)
    data[info.cryptoff : info.cryptoff + info.cryptsize] = decrypted
    return clear_cryptid(bytes(data))


# Read the decrypted __TEXT pages straight from the running process. __TEXT's
# file offset 0 maps to the image base, so the encrypted file range
# [cryptoff, cryptoff+cryptsize) is at (mainModule.base + cryptoff).
_DUMP_JS = """
rpc.exports = {
  dump: function (offset, size) {
    return Process.mainModule.base.add(offset).readByteArray(size);
  }
};
"""


def dump_decrypted_segment(device: object, target: int | str, info: Encryption) -> bytes:
    """Attach to the running app and read the decrypted encrypted-range bytes."""
    session = device.attach(target)  # type: ignore[attr-defined]
    script = session.create_script(_DUMP_JS)
    script.load()
    try:
        data = script.exports_sync.dump(info.cryptoff, info.cryptsize)
    finally:
        import contextlib

        with contextlib.suppress(Exception):
            script.unload()
        with contextlib.suppress(Exception):
            session.detach()
    if not data:
        raise FairPlayError(
            "the process returned no bytes for the encrypted range",
            diagnosis="the app may not be launched, or the module base is wrong",
        )
    return bytes(data)


def decrypt_macho(device: object, target: int | str, macho: bytes) -> bytes:
    """Decrypt one Mach-O using a live process dump; returns the plaintext Mach-O."""
    info = parse_encryption(macho)
    if info is None:
        raise FairPlayError("not an encrypted Mach-O", diagnosis="no LC_ENCRYPTION_INFO")
    if info.cryptid == 0:
        return macho
    return apply_decrypted(macho, dump_decrypted_segment(device, target, info))


def _read_guest_file(session: object, path: str, limit: int = 64 * 1024 * 1024) -> bytes:
    import base64

    result = session.call("files.read", {"path": path, "binary": True, "limit": limit})  # type: ignore[attr-defined]
    content = result.get("content", "")
    if result.get("encoding") == "base64":
        return base64.b64decode(content)
    return str(content).encode()


def installed_main_binary(session: object, bundle_id: str) -> str | None:
    """The installed app's main executable path on the guest."""
    listing = session.call("apps.list", {"filter": "all", "limit": 1000})  # type: ignore[attr-defined]
    entry = next((a for a in listing.get("apps", []) if a.get("bundle_id") == bundle_id), None)
    if entry is None or not entry.get("bundle_path"):
        return None
    bundle_path = str(entry["bundle_path"])
    plist = session.call("files.plist", {"path": f"{bundle_path}/Info.plist"}).get("plist", {})  # type: ignore[attr-defined]
    exe = plist.get("CFBundleExecutable")
    return f"{bundle_path}/{exe}" if exe else None


def decrypt_installed_app(
    session: object, device: object, bundle_id: str, out_path: Path | str
) -> Path:
    """Launch the installed app and dump its decrypted main binary to ``out_path``.

    The app must be installed with its original (Apple) signature so iOS
    FairPlay-decrypts it at launch; a re-signed copy stays encrypted or refuses
    to launch. Returns the output path.
    """
    import time

    binary_path = installed_main_binary(session, bundle_id)
    if binary_path is None:
        raise FairPlayError(
            f"{bundle_id} is not installed",
            diagnosis="install the App Store IPA first (its own signature)",
        )
    macho = _read_guest_file(session, binary_path)
    session.launch(bundle_id)  # type: ignore[attr-defined]
    time.sleep(1.5)
    try:
        pid = session.foreground().pid  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        raise FairPlayError("app not running to dump", diagnosis=str(exc)) from exc
    if not pid:
        raise FairPlayError("app not running to dump", diagnosis="no foreground pid")
    plain = decrypt_macho(device, int(pid), macho)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(plain)
    return out
