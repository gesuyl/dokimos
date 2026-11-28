# tests/intake/test_extract.py
import plistlib
import zipfile

import pytest

from dokimos.intake.extract import extract_bundle


def _ipa(tmp_path, executable=b"MZ\x90\x00fake-binary"):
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
    assert bundle.binary_path.read_bytes().startswith(b"MZ")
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
