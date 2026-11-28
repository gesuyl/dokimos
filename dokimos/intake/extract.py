# dokimos/intake/extract.py
"""Materialize the app binary + Info.plist from an IPA for static analysis.

Extracts ONLY those two files (never the whole payload) into the run dir."""

from __future__ import annotations

import plistlib
import zipfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ExtractedBundle:
    app_dir: Path
    binary_path: Path
    plist_path: Path
    bundle_id: str
    executable: str


def extract_bundle(ipa_path: Path, dest: Path) -> ExtractedBundle:
    with zipfile.ZipFile(ipa_path) as zf:
        names = zf.namelist()
        app_dirs = sorted(
            n.split("/")[1] for n in names if n.startswith("Payload/") and n.count("/") >= 2
        )
        if not app_dirs:
            raise ValueError(f"{ipa_path}: no Payload/*.app bundle found")
        app = app_dirs[0]
        try:
            plist_bytes = zf.read(f"Payload/{app}/Info.plist")
        except KeyError as exc:
            raise ValueError(f"{ipa_path}: no Info.plist in Payload/{app}") from exc
        info = plistlib.loads(plist_bytes)
        executable = str(info.get("CFBundleExecutable", ""))
        if not executable:
            raise ValueError(f"{ipa_path}: Info.plist has no CFBundleExecutable")
        if Path(executable).name != executable:
            raise ValueError(
                f"{ipa_path}: CFBundleExecutable {executable!r} is not a plain name — "
                "refusing to extract"
            )
        try:
            binary_bytes = zf.read(f"Payload/{app}/{executable}")
        except KeyError as exc:
            raise ValueError(f"{ipa_path}: executable {executable} missing in bundle") from exc
    dest.mkdir(parents=True, exist_ok=True)
    plist_path = dest / "Info.plist"
    binary_path = dest / executable
    plist_path.write_bytes(plist_bytes)
    binary_path.write_bytes(binary_bytes)
    return ExtractedBundle(
        dest, binary_path, plist_path, str(info.get("CFBundleIdentifier", "?")), executable
    )
