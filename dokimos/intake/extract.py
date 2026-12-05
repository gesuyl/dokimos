"""Materialize selected bundle files from an IPA for static analysis."""

from __future__ import annotations

import plistlib
import stat
import zipfile
import zlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from xml.parsers.expat import ExpatError

from dokimos.intake.macho import parse_cryptid, validate_macho


@dataclass(frozen=True)
class MainBundleInputs:
    archive_app_path: str
    executable: str
    info: dict
    plist_bytes: bytes
    binary_bytes: bytes


@dataclass(frozen=True)
class BundleComponent:
    kind: str
    archive_path: str
    binary_path: Path
    plist_path: Path | None


@dataclass(frozen=True)
class ExtractedBundle:
    app_dir: Path
    binary_path: Path
    plist_path: Path
    bundle_id: str
    executable: str
    components: tuple[BundleComponent, ...] = ()
    archive_binary_path: str | None = None
    archive_plist_path: str | None = None
    skipped_components: tuple[tuple[str, str], ...] = ()
    # Archive path of the primary bundle (e.g. "Payload/x.app"); the secrets
    # check scans its text-ish members.
    archive_app_path: str | None = None


def _plain_name(name: str) -> bool:
    return name.isprintable() and name not in {".", ".."} and "/" not in name and "\\" not in name


def _index_members(archive: zipfile.ZipFile) -> dict[str, list[zipfile.ZipInfo]]:
    entries: dict[str, list[zipfile.ZipInfo]] = defaultdict(list)
    for entry in archive.infolist():
        entries[entry.filename].append(entry)
    return entries


def _read_member(
    archive: zipfile.ZipFile, entries: dict[str, list[zipfile.ZipInfo]], name: str
) -> bytes:
    matches = entries.get(name, [])
    if len(matches) > 1:
        raise ValueError(f"duplicate archive member: {name}")
    if not matches:
        raise ValueError(f"missing archive member: {name}")
    entry = matches[0]
    mode = stat.S_IFMT(entry.external_attr >> 16)
    if entry.orig_filename != name or mode not in {0, stat.S_IFREG}:
        raise ValueError(f"archive member is not a regular file: {name}")
    try:
        return archive.read(entry)
    except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error) as exc:
        raise ValueError(f"unreadable archive member: {name}") from exc


def _read_plist(data: bytes) -> dict:
    try:
        info = plistlib.loads(data)
    except (ValueError, ExpatError, TypeError, OverflowError, AttributeError, IndexError) as exc:
        raise ValueError("invalid Info.plist") from exc
    if not isinstance(info, dict):
        raise ValueError("Info.plist is not a dictionary")
    return info


def _executable_name(info: dict) -> str:
    executable = info.get("CFBundleExecutable")
    if not executable:
        raise ValueError("Info.plist has no CFBundleExecutable")
    if not isinstance(executable, str) or not _plain_name(executable):
        raise ValueError("CFBundleExecutable is not a plain name")
    if executable.casefold() == "info.plist":
        raise ValueError("CFBundleExecutable conflicts with Info.plist")
    return executable


def read_main_bundle(
    archive: zipfile.ZipFile, entries: dict[str, list[zipfile.ZipInfo]] | None = None
) -> MainBundleInputs:
    """Resolve the same primary bundle and members for provenance and extraction."""
    if entries is None:
        entries = _index_members(archive)
    paths = (name.split("/", 2) for name in entries)
    apps = {
        parts[1]
        for parts in paths
        if len(parts) == 3 and parts[0] == "Payload" and parts[1].endswith(".app")
    }
    if len(apps) != 1:
        reason = "multiple" if apps else "no"
        raise ValueError(f"{archive.filename or 'IPA'}: {reason} Payload/*.app bundles found")
    app_name = next(iter(apps))
    if not _plain_name(app_name):
        raise ValueError("unsafe Payload/*.app archive path")
    app = f"Payload/{app_name}"
    plist_bytes = _read_member(archive, entries, f"{app}/Info.plist")
    info = _read_plist(plist_bytes)
    executable = _executable_name(info)
    binary_bytes = _read_member(archive, entries, f"{app}/{executable}")
    return MainBundleInputs(app, executable, info, plist_bytes, binary_bytes)


def _component_locations(
    names: Iterable[str], app: str
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    locations: dict[str, str] = {}
    skipped: list[tuple[str, str]] = []
    prefix = f"{app}/"
    for name in names:
        if not name.startswith(prefix):
            continue
        parts = name[len(prefix) :].removesuffix("/").split("/")
        if not all(_plain_name(part) for part in parts):
            if name.endswith(".dylib") or any(
                part.endswith((".framework", ".appex")) for part in parts
            ):
                skipped.append((ascii(name), "unsafe component archive path"))
            continue
        for index, part in enumerate(parts, start=1):
            if part.endswith(".framework"):
                locations[prefix + "/".join(parts[:index])] = "framework"
            elif part.endswith(".appex"):
                locations[prefix + "/".join(parts[:index])] = "extension"
        if name.endswith(".dylib"):
            locations[name] = "dylib"
    return locations, skipped


def _extract_components(
    archive: zipfile.ZipFile,
    entries: dict[str, list[zipfile.ZipInfo]],
    app: str,
    main_binary: str,
    dest: Path,
) -> tuple[tuple[BundleComponent, ...], tuple[tuple[str, str], ...]]:
    components: list[BundleComponent] = []
    seen_binaries = {main_binary}
    locations, skipped = _component_locations(entries, app)
    for index, (location, kind) in enumerate(sorted(locations.items()), start=1):
        binary_member = location
        plist_bytes = None
        try:
            if kind != "dylib":
                plist_member = f"{location}/Info.plist"
                if kind == "framework" and plist_member not in entries:
                    executable = _executable_name(
                        {
                            "CFBundleExecutable": location.rsplit("/", 1)[-1].removesuffix(
                                ".framework"
                            )
                        }
                    )
                else:
                    plist_bytes = _read_member(archive, entries, plist_member)
                    executable = _executable_name(_read_plist(plist_bytes))
                binary_member = f"{location}/{executable}"
            if binary_member in seen_binaries:
                continue
            seen_binaries.add(binary_member)
            binary_bytes = _read_member(archive, entries, binary_member)
            validate_macho(binary_bytes)
            if parse_cryptid(binary_bytes) > 0:
                raise ValueError("encrypted Mach-O")
        except ValueError as exc:
            skipped.append((binary_member, str(exc)))
            continue
        # Numbered local paths never reproduce archive directories or symlinks.
        directory = dest / str(index)
        directory.mkdir(parents=True, exist_ok=True)
        binary_path = directory / "binary"
        binary_path.write_bytes(binary_bytes)
        plist_path = None
        if plist_bytes is not None:
            plist_path = directory / "Info.plist"
            plist_path.write_bytes(plist_bytes)
        components.append(BundleComponent(kind, binary_member, binary_path, plist_path))
    return tuple(sorted(components, key=lambda item: item.archive_path)), tuple(sorted(skipped))


def extract_bundle(ipa_path: Path, dest: Path) -> ExtractedBundle:
    with zipfile.ZipFile(ipa_path) as archive:
        entries = _index_members(archive)
        main = read_main_bundle(archive, entries)
        validate_macho(main.binary_bytes)
        if parse_cryptid(main.binary_bytes) > 0:
            raise ValueError("main executable is an encrypted Mach-O")
        app = main.archive_app_path
        executable = main.executable
        plist_member = f"{app}/Info.plist"
        binary_member = f"{app}/{executable}"

        dest.mkdir(parents=True, exist_ok=True)
        plist_path = dest / "Info.plist"
        binary_path = dest / executable
        plist_path.write_bytes(main.plist_bytes)
        binary_path.write_bytes(main.binary_bytes)
        components_dir = (
            "embedded-components" if executable.casefold() == "components" else "components"
        )
        components, skipped = _extract_components(
            archive, entries, app, binary_member, dest / components_dir
        )
    return ExtractedBundle(
        dest,
        binary_path,
        plist_path,
        str(main.info.get("CFBundleIdentifier", "?")),
        executable,
        components,
        binary_member,
        plist_member,
        skipped,
        main.archive_app_path,
    )
