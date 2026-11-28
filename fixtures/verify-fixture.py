#!/usr/bin/env python3
"""Verify the static markers built into the synthetic fixture IPAs."""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import re
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

FIXTURES = Path(__file__).parent
IPA = FIXTURES / "out" / "VulnFixture.ipa"
SECRET = b"DOKIMOS_FX_API_2f8d1c64b09a"
ENDPOINT = b"fixture.dokimos.test"
SERVICE = b"com.dokimos.fixture"
BUNDLE_ID = "com.dokimos.fixture"
# Jailbreak-indicator literals.
JAILBREAK_MARKERS = (
    b"/Applications/Cydia.app",
    b"/bin/bash",
    b"/usr/sbin/sshd",
    b"/etc/apt",
)

MH_MAGIC_64 = 0xFEEDFACF

# Network-behavior fixture.
V3_IPA = FIXTURES / "out" / "VulnFixtureV3.ipa"
V3_PIN_SWIFT = FIXTURES / "fixture-app" / "SourcesV3" / "PinnedCA.generated.swift"
V3_CA_PEM = Path(
    os.environ.get("MITM_CA", str(Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"))
)
V3_HOSTNAMES = (
    b"pinned.dokimos.test",
    b"ok.dokimos.test",
    b"unresolvable.dokimos.test",
    b"slow.dokimos.test",
    b"web.dokimos.test",
    b"leak.dokimos.test",
)
V3_TOKEN = b"DOKIMOS_FX_NETTOKEN_91c2"


def _ca_pin_b64() -> str:
    """base64(SHA256(DER of the CA cert)) — what build-fixture.sh --v3 computes
    with `openssl x509 -outform DER | openssl dgst -sha256 -binary | base64`
    (first CERTIFICATE block, like openssl reads a PEM)."""
    match = re.search(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
        V3_CA_PEM.read_text(),
        re.DOTALL,
    )
    if match is None:
        raise ValueError(f"no CERTIFICATE block in {V3_CA_PEM}")
    der = base64.b64decode("".join(match.group(1).split()), validate=True)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def verify_v3() -> int:
    failures: list[str] = []
    if not V3_IPA.is_file():
        print(f"FAIL: {V3_IPA} not built — run ./build-fixture.sh --v3 first")
        return 1
    if not V3_PIN_SWIFT.is_file():
        print(f"FAIL: {V3_PIN_SWIFT} missing — run ./build-fixture.sh --v3 first")
        return 1
    match = re.search(r'sha256Base64\s*=\s*"([^"]+)"', V3_PIN_SWIFT.read_text())
    if match is None:
        print(f"FAIL: no sha256Base64 constant in {V3_PIN_SWIFT}")
        return 1
    pin = match.group(1)
    try:
        pin_ca = _ca_pin_b64()
    except (OSError, ValueError) as exc:
        print(f"FAIL: cannot recompute pin from CA PEM: {exc}")
        return 1
    if pin != pin_ca:
        failures.append(f"PinnedCA constant {pin!r} != current CA pin {pin_ca!r} (stale build?)")

    with tempfile.TemporaryDirectory(), zipfile.ZipFile(V3_IPA) as zf:
        names = zf.namelist()
        app_dir = next(
            (n for n in names if n.startswith("Payload/") and n.endswith(".app/")),
            None,
        )
        if app_dir is None:
            print("FAIL: no Payload/*.app in the ipa")
            return 1
        try:
            binary_name = str(
                plistlib.loads(zf.read(f"{app_dir}Info.plist")).get("CFBundleExecutable", "")
            )
        except KeyError:
            binary_name = ""
        if not binary_name:
            print("FAIL: CFBundleExecutable missing from Info.plist")
            return 1
        binary = zf.read(f"{app_dir}{binary_name}")
        for hostname in V3_HOSTNAMES:
            if hostname not in binary:
                failures.append(f"hostname {hostname.decode()} not found in binary")
        if V3_TOKEN not in binary:
            failures.append("leak token DOKIMOS_FX_NETTOKEN_91c2 not found in binary")
        if pin.encode() not in binary:
            failures.append("PinnedCA base64 constant not found in binary")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("OK: all v3 markers + CA pin present in VulnFixtureV3.ipa")
    return 0


def verify_v1() -> int:
    failures: list[str] = []
    if not IPA.is_file():
        print(f"FAIL: {IPA} not built — run ./build-fixture.sh first")
        return 1

    with tempfile.TemporaryDirectory(), zipfile.ZipFile(IPA) as zf:
        names = zf.namelist()
        app_dir = next(
            (n for n in names if n.startswith("Payload/") and n.endswith(".app/")),
            None,
        )
        if app_dir is None:
            print("FAIL: no Payload/*.app in the ipa")
            return 1
        binary_name = None
        try:
            info = plistlib.loads(zf.read(f"{app_dir}Info.plist"))
            binary_name = str(info.get("CFBundleExecutable", ""))
            if info.get("CFBundleIdentifier") != BUNDLE_ID:
                got = info.get("CFBundleIdentifier")
                failures.append(f"bundle id {got!r} != {BUNDLE_ID!r}")
            # Check the expected Info.plist markers.
            if info.get("NSPhotoLibraryUsageDescription") != "save photos for reports":
                failures.append("NSPhotoLibraryUsageDescription missing/changed")
            ats = (info.get("NSAppTransportSecurity") or {}).get("NSExceptionDomains") or {}
            if not ats.get("cleartext.dokimos.test", {}).get("NSExceptionAllowsInsecureHTTPLoads"):
                failures.append("ATS exception domain cleartext.dokimos.test missing")
            schemes = [
                s for t in info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])
            ]
            if "vulnfixture" not in schemes:
                failures.append("URL scheme vulnfixture missing")
        except KeyError:
            failures.append("Payload/*.app/Info.plist missing")
        if not binary_name:
            failures.append("CFBundleExecutable missing from Info.plist")
        else:
            binary = zf.read(f"{app_dir}{binary_name}")
            # 1: hardcoded secret compiled into the binary
            if SECRET not in binary:
                failures.append("hardcoded secret string not found in binary")
            # 3: keychain service string — the only statically-assertable
            # marker of the unprotected keychain item
            if SERVICE not in binary:
                failures.append("keychain service string not found in binary")
            # 4: endpoint host present (the unpinned request target)
            if ENDPOINT not in binary:
                failures.append("fixture.dokimos.test endpoint not found in binary")
            # Check jailbreak-indicator literals retained by the login error path.
            for marker in JAILBREAK_MARKERS:
                if marker not in binary:
                    failures.append(f"jailbreak indicator {marker!r} stripped from binary")
            # arm64 thin Mach-O
            if struct.unpack("<I", binary[:4])[0] != MH_MAGIC_64:
                failures.append("main binary is not thin arm64 Mach-O")

    # The VM fixture check verifies the dynamic behaviors.
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("OK: all statically assertable markers present in VulnFixture.ipa")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["--v3"]:
        sys.exit(verify_v3())
    if args:
        print("usage: verify-fixture.py [--v3]", file=sys.stderr)
        sys.exit(2)
    sys.exit(verify_v1())
