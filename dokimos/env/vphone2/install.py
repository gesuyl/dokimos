"""Install an IPA on a vphone 2.x guest (host-side re-sign + ``apps.install``).

The 1.x route was TrollStore (preferred) or in-guest ``ldid`` + ``uicache``; both
need a shell. 2.x's ``apps.install`` re-signs and bypasses installd, but it keeps
the app's **existing** entitlements -- an unsigned app has none, so a keychain
write (``SecItemAdd``) fails with a missing-entitlement error. The fix is to
fake-sign on the host with the two entitlements an app needs to reach its own
keychain, then install: ``vphone-cli sign`` (which replaced ldid) with
``application-identifier`` + ``keychain-access-groups`` entitlements (verified:
the app's ``SecItemAdd`` then lands, and ``keychain.list`` shows the item). No
signing identity is required.
"""

from __future__ import annotations

import plistlib
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.env.vphone2.session import VphoneSession
from dokimos.env.vphone2.vphone import VphoneCLI

_ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>application-identifier</key>
  <string>{bundle_id}</string>
  <key>keychain-access-groups</key>
  <array>
    <string>{bundle_id}</string>
  </array>
</dict>
</plist>
"""


class InstallError(Exception):
    def __init__(self, message: str, *, diagnosis: str) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class InstalledApp:
    bundle_id: str
    bundle_path: str | None
    data_container: str | None


def sign_ipa(
    ipa_path: Path, bundle_id: str, *, vphone_cli: Path, workdir: Path | None = None
) -> Path:
    """Fake-sign ``ipa_path`` with keychain entitlements; return the signed copy.

    Uses ``vphone-cli sign`` — 2.19.0 replaced ldid with it ("there is no way
    back to the external tool"), so the Homebrew ``ldid`` is not needed.
    """
    staging = (
        Path(workdir) if workdir is not None else Path(tempfile.mkdtemp(prefix="dokimos-sign-"))
    )
    staging.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ipa_path) as archive:
        archive.extractall(staging)
    payload = staging / "Payload"
    # ditto/zip can leave AppleDouble "._X.app" siblings; keep real .app directories.
    apps = sorted(p for p in payload.glob("*.app") if p.is_dir() and not p.name.startswith("._"))
    if not apps:
        raise InstallError(
            f"{ipa_path.name} has no Payload/*.app",
            diagnosis="the IPA is malformed or uses a non-standard layout",
        )
    app_dir = apps[0]
    info = plistlib.loads((app_dir / "Info.plist").read_bytes())
    executable = app_dir / str(info["CFBundleExecutable"])
    entitlements = staging / "entitlements.plist"
    entitlements.write_text(_ENTITLEMENTS.format(bundle_id=bundle_id))
    proc = subprocess.run(
        [
            str(vphone_cli),
            "sign",
            "--entitlements",
            str(entitlements),
            "--identifier",
            bundle_id,
            # --merge is ldid's -M: merge over the app's own entitlements rather
            # than replacing them. Without it a re-sign silently drops a signed
            # app's entitlements (sandbox, associated-domains, aps-environment).
            "--merge",
            str(executable),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise InstallError(
            f"vphone-cli sign failed on {executable.name}",
            diagnosis=(proc.stderr.strip() or proc.stdout.strip())[:300],
        )
    signed = staging / f"{ipa_path.stem}-signed.ipa"
    subprocess.run(
        ["ditto", "-c", "-k", "--keepParent", str(payload), str(signed)],
        check=True,
    )
    return signed


def install_app(
    cli: VphoneCLI, machine: str, session: VphoneSession, ipa_path: Path
) -> InstalledApp:
    """Push the signed IPA and install it through ``apps.install``."""
    remote = f"/private/var/tmp/{ipa_path.name}"
    cli.guest_push(machine, ipa_path, remote)
    result: Any = session.call("apps.install", {"path": remote})
    if not isinstance(result, dict) or not result.get("bundle_id"):
        raise InstallError(
            "apps.install did not report an installed bundle",
            diagnosis=f"unexpected result: {result!r}"[:300],
        )
    # No `system.uicache`: `apps.install` already registers the app ("as a User
    # app"), and `system.uicache` with no directory targets the bootstrap's
    # /Applications (vphoned runs from the system volume, so it finds none) —
    # a no-op that only renamed a step. The drive's launch verifies anyway.
    return InstalledApp(
        bundle_id=str(result["bundle_id"]),
        bundle_path=result.get("bundle_path"),
        data_container=result.get("data_container"),
    )


def install_ipa(
    cli: VphoneCLI, machine: str, session: VphoneSession, ipa_path: Path, bundle_id: str
) -> InstalledApp:
    """Sign then install; the one call the pipeline uses."""
    signed = sign_ipa(ipa_path, bundle_id, vphone_cli=cli.binary)
    return install_app(cli, machine, session, signed)
