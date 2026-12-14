"""Locate and acquire the Core Bundle (``VPhone.bundle``) without vphone-launchpad."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dokimos.env.vphone2.errors import Vphone2Error

VPHONE_ROOT = Path.home() / ".vphone"
BUNDLES_ROOT = VPHONE_ROOT / "bundles"

_API = "https://api.github.com/repos/{repo}/releases?per_page=30"


@dataclass(frozen=True)
class Release:
    version: str
    asset_name: str
    download_url: str
    sha256: str


def library_root(vphone_root: Path | None = None) -> Path:
    """The machine library root, resolved the way vphone resolves it.

    ``VPhoneLibrary.defaultRoot()``: ``$VPHONE_LIBRARY_ROOT`` first, else the
    user-data root (``$VPHONE_ROOT`` or ``~/.vphone``) ``/machines``. Honor the
    same override so the CLI that creates a machine and the waiter that polls its
    ``vphone.sock`` resolve the *same* directory — an ignored env var made
    dokimos look in ``~/.vphone/machines`` while vphone created elsewhere.

    Callers pass ``cfg.library_root or library_root(cfg.vphone_root)`` — an
    explicit ``library_root`` config still wins.
    """
    override = os.environ.get("VPHONE_LIBRARY_ROOT")
    if override:
        return Path(override)
    return (vphone_root or VPHONE_ROOT) / "machines"


def bundle_path(version: str, *, root: Path = BUNDLES_ROOT) -> Path:
    return root / version / "VPhone.bundle"


def bundle_executable(bundle: Path, name: str) -> Path:
    return bundle / "Contents" / "MacOS" / name


def fetch_release(repo: str, version: str) -> Release:
    request = urllib.request.Request(
        _API.format(repo=repo),
        headers={"Accept": "application/vnd.github+json", "User-Agent": "dokimos"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 — fixed https host
            payload = json.load(response)
    except (OSError, ValueError) as exc:  # URLError/HTTPError are OSError; bad JSON is ValueError
        raise Vphone2Error(
            f"could not read the {repo} release list", diagnosis=str(exc)[:300]
        ) from exc
    for release in payload:
        if release.get("tag_name") != version or release.get("draft"):
            continue
        for asset in release.get("assets", []):
            name = asset.get("name", "")
            digest = asset.get("digest") or ""
            if (
                name.startswith("VPhone-")
                and name.endswith(".zip")
                and digest.startswith("sha256:")
            ):
                return Release(
                    version, name, asset["browser_download_url"], digest.removeprefix("sha256:")
                )
    raise Vphone2Error(
        f"release {version} has no VPhone-<version>.zip asset",
        diagnosis=f"checked {repo} releases for a sha256-digested VPhone zip",
    )


def download(url: str, dest: Path) -> str:
    """Download ``url`` to ``dest``, hashing as it streams; return its sha256.

    vphone hashes while it streams; the old ``urlretrieve`` plus a second
    ``_sha256`` pass read the whole ~1 GB asset twice.
    """
    digest = hashlib.sha256()
    request = urllib.request.Request(  # noqa: S310 — a pinned https release URL
        url, headers={"User-Agent": "dokimos"}
    )
    try:
        with urllib.request.urlopen(request) as response, dest.open("wb") as handle:  # noqa: S310
            while chunk := response.read(1 << 20):
                digest.update(chunk)
                handle.write(chunk)
    except OSError as exc:
        raise Vphone2Error(f"could not download {url}", diagnosis=str(exc)[:300]) from exc
    return digest.hexdigest()


def unpack(archive: Path, into: Path) -> Path:
    into.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["ditto", "-x", "-k", str(archive), str(into)], capture_output=True, text=True
    )
    if res.returncode != 0:
        raise Vphone2Error("could not unpack the Core Bundle", diagnosis=res.stderr.strip()[:300])
    found = sorted(into.glob("**/VPhone.bundle"))
    if not found:
        raise Vphone2Error(
            "the release asset did not contain VPhone.bundle", diagnosis=f"looked under {into}"
        )
    return found[0]


def ensure_bundle(
    version: str,
    *,
    repo: str = "Lakr233/vphone-cli",
    asset_url: str | None = None,
    root: Path = BUNDLES_ROOT,
    fetch: Callable[[str, str], Release] = fetch_release,
    download: Callable[[str, Path], str] = download,
    unpack: Callable[[Path, Path], Path] = unpack,
) -> Path:
    """Return ``root/<version>/VPhone.bundle``, downloading and verifying it if absent."""
    dest = bundle_path(version, root=root)
    if bundle_executable(dest, "vphone-cli").is_file():
        return dest
    release = (
        Release(version, Path(asset_url).name, asset_url, "") if asset_url else fetch(repo, version)
    )
    with tempfile.TemporaryDirectory(prefix="dokimos-bundle-") as tmp:
        archive = Path(tmp) / release.asset_name
        digest = download(release.download_url, archive)
        if release.sha256 and digest != release.sha256:
            raise Vphone2Error(
                f"{release.asset_name} failed its sha256 check",
                diagnosis="re-download the release; if it persists the pin is wrong",
            )
        bundle = unpack(archive, Path(tmp) / "unpacked")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(bundle, dest, symlinks=True)
        # The README promises an unquarantined bundle: drop the xattr here so
        # Gatekeeper cannot gate the ad-hoc executables (AMFI still does). The
        # lazy import avoids a module-load cycle with host_policy.
        from dokimos.env.vphone2.host_policy import strip_quarantine

        strip_quarantine(dest)
    return dest
