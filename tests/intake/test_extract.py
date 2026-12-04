# tests/intake/test_extract.py
import plistlib
import struct
import zipfile
from pathlib import Path

import pytest

from dokimos.intake.extract import extract_bundle

_APP = "Payload/Demo.app"
_MACHO = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0)


def _ipa(tmp_path, executable=_MACHO):
    ipa = tmp_path / "Demo.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist",
            plistlib.dumps(
                {"CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": "DemoApp"}
            ),
        )
        zf.writestr("Payload/Demo.app/DemoApp", executable)
        zf.writestr("Payload/Demo.app/en.lproj/Localizable.strings", b"junk")
    return ipa


def test_extracts_only_plist_and_binary(tmp_path):
    bundle = extract_bundle(_ipa(tmp_path), tmp_path / "out")
    assert bundle.bundle_id == "com.example.demo"
    assert bundle.executable == "DemoApp"
    assert bundle.binary_path.read_bytes() == _MACHO
    import plistlib as pl

    assert pl.loads(bundle.plist_path.read_bytes())["CFBundleExecutable"] == "DemoApp"
    assert not (tmp_path / "out" / "en.lproj").exists()


def test_missing_payload_raises(tmp_path):
    ipa = tmp_path / "Empty.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("README.txt", b"x")
    with pytest.raises(ValueError, match="Payload"):
        extract_bundle(ipa, tmp_path / "out")


def _ipa_with_executable(tmp_path, executable):
    ipa = tmp_path / f"Evil-{abs(hash(executable)) % 1000}.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist",
            plistlib.dumps(
                {"CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": executable}
            ),
        )
        zf.writestr("Payload/Demo.app/some-binary", b"MZ\x90\x00fake")
    return ipa


@pytest.mark.parametrize("executable", ["../../evil", "/bin/evil", "sub/dir/evil"])
def test_hostile_bundle_executable_rejected(tmp_path, executable):
    with pytest.raises(ValueError, match="not a plain name"):
        extract_bundle(_ipa_with_executable(tmp_path, executable), tmp_path / "out")


def test_plain_executable_name_still_extracts(tmp_path):
    bundle = extract_bundle(_ipa(tmp_path), tmp_path / "out")
    assert bundle.executable == "DemoApp"


def test_extract_rejects_non_macho_main_before_writing(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    with pytest.raises(ValueError, match="Mach-O"):
        extract_bundle(_ipa(tmp_path, executable=b"fixture text instead of Mach-O"), dest)
    assert not dest.exists()


def test_extracts_supported_components_of_selected_app(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path)
    extension = f"{_APP}/PlugIns/Widget.appex"
    framework = f"{extension}/Frameworks/Example.framework"
    library = f"{_APP}/Frameworks/libExample.dylib"
    with zipfile.ZipFile(ipa, "a") as zf:
        zf.writestr(f"{framework}/Example", _MACHO + b"\x00framework marker\x00")
        zf.writestr(f"{extension}/Widget", _MACHO)
        zf.writestr(f"{extension}/Info.plist", plistlib.dumps({"CFBundleExecutable": "Widget"}))
        zf.writestr(library, _MACHO)
        zf.writestr(f"{_APP}/Documents/resource.bin", b"resource")
        zf.writestr("Payload/Other.bundle/Frameworks/Other.dylib", _MACHO)
        zf.writestr("Payload/A-metadata/readme.txt", b"not an app bundle")

    dest = tmp_path / "out"
    bundle = extract_bundle(ipa, dest)
    assert bundle.binary_path == dest / "DemoApp"
    assert bundle.plist_path == dest / "Info.plist"
    assert bundle.archive_binary_path == f"{_APP}/DemoApp"
    assert bundle.archive_plist_path == f"{_APP}/Info.plist"
    assert [(item.kind, item.archive_path) for item in bundle.components] == [
        ("dylib", library),
        ("framework", f"{framework}/Example"),
        ("extension", f"{extension}/Widget"),
    ]
    assert bundle.skipped_components == ()
    dylib, nested, widget = bundle.components
    assert dylib.plist_path is None
    assert nested.binary_path.read_bytes().endswith(b"\x00framework marker\x00")
    assert widget.plist_path is not None
    assert plistlib.loads(widget.plist_path.read_bytes())["CFBundleExecutable"] == "Widget"
    materialized = {bundle.binary_path, bundle.plist_path, widget.plist_path}
    materialized.update(item.binary_path for item in bundle.components)
    assert {path for path in dest.rglob("*") if path.is_file()} == materialized


def test_skips_ambiguous_encrypted_and_invalid_component_members(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path)
    duplicate = f"{_APP}/Frameworks/libDuplicate.dylib"
    encrypted = f"{_APP}/Frameworks/libEncrypted.dylib"
    invalid = f"{_APP}/Frameworks/libInvalid.dylib"
    extension = f"{_APP}/PlugIns/Bad.appex"
    command = struct.pack("<6I", 0x2C, 24, 0, 0, 1, 0)
    macho_encrypted = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 1, 24, 0, 0)
    with zipfile.ZipFile(ipa, "a") as zf:
        zf.writestr(duplicate, _MACHO)
        with pytest.warns(UserWarning, match="Duplicate name"):
            zf.writestr(duplicate, _MACHO)
        zf.writestr(encrypted, macho_encrypted + command)
        zf.writestr(invalid, b"not a Mach-O")
        zf.writestr(f"{extension}/Info.plist", plistlib.dumps({"CFBundleExecutable": "../outside"}))

    bundle = extract_bundle(ipa, tmp_path / "out")
    assert bundle.components == ()
    skipped = dict(bundle.skipped_components)
    assert "duplicate" in skipped[duplicate].lower()
    assert "encrypted" in skipped[encrypted].lower()
    assert "Mach-O" in skipped[invalid]
    assert "plain name" in skipped[extension]
    assert not (tmp_path / "outside").exists()


def test_rejects_duplicate_main_bundle_member(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path)
    with zipfile.ZipFile(ipa, "a") as zf, pytest.warns(UserWarning, match="Duplicate name"):
        zf.writestr(f"{_APP}/DemoApp", _MACHO)
    with pytest.raises(ValueError, match="duplicate"):
        extract_bundle(ipa, tmp_path / "out")


def test_rejects_ambiguous_top_level_apps(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path)
    with zipfile.ZipFile(ipa, "a") as zf:
        zf.writestr("Payload/Other.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "Other"}))
        zf.writestr("Payload/Other.app/Other", _MACHO)
    with pytest.raises(ValueError, match="multiple Payload/"):
        extract_bundle(ipa, tmp_path / "out")


def test_skips_malformed_component_metadata_and_unsafe_archive_paths(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path)
    malformed = f"{_APP}/PlugIns/Malformed.appex"
    unsafe = f"{_APP}/Frameworks/unsafe\nname.dylib"
    with zipfile.ZipFile(ipa, "a") as zf:
        zf.writestr(
            malformed + "/Info.plist",
            b"<?xml version='1.0'?><plist><dict><key>Date</key><date>invalid</date></dict></plist>",
        )
        zf.writestr(unsafe, _MACHO)
        zf.writestr(f"{_APP}/Frameworks/libExample.dylib", _MACHO)

    bundle = extract_bundle(ipa, tmp_path / "out")
    assert [item.archive_path for item in bundle.components] == [
        f"{_APP}/Frameworks/libExample.dylib"
    ]
    assert {reason for _, reason in bundle.skipped_components} == {
        "invalid Info.plist",
        "unsafe component archive path",
    }
    assert all(path.isprintable() for path, _ in bundle.skipped_components)
