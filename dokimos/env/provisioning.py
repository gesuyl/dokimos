"""Guest provisioning via vphone's documented debs drop-in (black-box surface).

.. deprecated:: 2026-12-09 (vphone 2.x repivot)
    The 1.x `.deb` drop-in path this drives is brittle (`vphone_jb_setup.sh`
    aborts at its `exec > >(tee …)` line when `/dev/fd` is unset) and is
    replaced by vphone 2.x templates plus `bootstrap.install`/`bootstrap.packages`
    (roothide). Kept only until the 2.x lifecycle is wired. See
    `docs/foundations/repivot-vphone-2x.md`.
"""

from __future__ import annotations

import shutil
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

from dokimos.config import DokimosConfig

DEBS_LIST = Path(__file__).parent.parent / "provisioning" / "debs.list"
REQUIRED_TOOLS = ("uiopen", "curl", "ldid", "uicache")
_AR_MAGIC = b"!<arch>"
_REPO_ROOT = Path(__file__).resolve().parents[2]


class DebError(Exception):
    def __init__(self, message: str, *, diagnosis: str = "") -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


class Downloader(Protocol):
    def fetch(self, url: str, dest: Path) -> None: ...


class UrlDownloader:
    # Retry 403 and 404 responses with a browser user agent for repositories that reject urllib.
    USER_AGENT = "dokimos-deb-fetcher/0.1 (+authorized-assessment-tooling)"
    BROWSER_UA = (
        "Mozilla/5.0 (Macintosh; ARM64 Mac OS X) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.4 Safari/605.1.15"
    )

    def fetch(self, url: str, dest: Path) -> None:
        for user_agent in (self.USER_AGENT, self.BROWSER_UA):
            request = urllib.request.Request(url, headers={"User-Agent": user_agent})
            try:
                with urllib.request.urlopen(request, timeout=60) as resp:
                    dest.write_bytes(resp.read())
                return
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 404) and user_agent != self.BROWSER_UA:
                    continue
                raise


class GuestShell(Protocol):
    """The slice of SshClient that verify_guest_tools needs."""

    def run(self, cmd: str, timeout: float | None = None) -> tuple[int, str, str]: ...


def _urls() -> list[str]:
    lines = DEBS_LIST.read_text().splitlines() if DEBS_LIST.exists() else []
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def golden_deb_paths(build_dir: Path | None = None) -> list[Path]:
    """Every locally-built ``re.dokimos.*`` package to bake into the golden.

    Built by ``guest/build.sh``; found under ``guest/build``. Empty until built,
    which is why :func:`stage_extra_debs` takes ``require_local`` at the call site.
    """
    build = build_dir or (_REPO_ROOT / "guest" / "build")
    return sorted(build.glob("re.dokimos.*.deb"))


def _verify_ar(path: Path, label: str) -> None:
    if not path.read_bytes().startswith(_AR_MAGIC):
        raise DebError(
            f"{path} is not a .deb (ar magic missing)",
            diagnosis=f"the package for {label} is malformed — rebuild or re-check the URL pin",
        )


def _stage_local(paths: Iterable[Path], cache: Path, *, require: bool) -> list[Path]:
    staged: list[Path] = []
    for src in paths:
        if not src.is_file():
            if require:
                raise DebError(
                    f"local .deb not found: {src}",
                    diagnosis="run `./guest/build.sh` to build the supervisor .deb first",
                )
            continue
        dest = cache / src.name
        if src.resolve() != dest.resolve():
            shutil.copy2(src, dest)
        _verify_ar(dest, str(src))
        staged.append(dest)
    if require and not staged:
        raise DebError(
            "no supervisor .deb to bake into the golden",
            diagnosis="run `./guest/build.sh` (it emits re.dokimos.guestd_*.deb)",
        )
    return staged


def stage_extra_debs(
    config: DokimosConfig,
    downloader: Downloader | None = None,
    *,
    local: Iterable[Path] = (),
    require_local: bool = False,
) -> list[Path]:
    """Stage third-party (downloaded) and locally-built debs into ``~/.vphone/debs``.

    vphone-cli dpkg-installs that directory on the golden VM's **first boot**, so
    anything here — including our own supervisor package — lands in the golden and
    every clone inherits it.
    """
    assert config.vphone_root is not None
    downloader = downloader or UrlDownloader()
    cache = config.vphone_root / "debs"
    cache.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    for url in _urls():
        dest = cache / url.rsplit("/", 1)[-1]
        if not dest.exists():
            downloader.fetch(url, dest)
        _verify_ar(dest, url)
        staged.append(dest)
    staged.extend(_stage_local(local, cache, require=require_local))
    return staged


def verify_guest_tools(ssh: GuestShell) -> dict[str, bool]:
    results: dict[str, bool] = {}
    for tool in REQUIRED_TOOLS:
        # `which` is not installed on the guest; `command -v` is a shell builtin
        # and resolves under the PATH prefix SshClient.run applies.
        rc, out, _ = ssh.run(f"command -v {tool}", timeout=15)
        results[tool] = rc == 0 and bool(out.strip())
    return results


class ProvisioningError(Exception):
    def __init__(
        self,
        message: str,
        *,
        diagnosis: str,
        running_vms: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis
        self.running_vms = running_vms
