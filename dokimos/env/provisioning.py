"""Guest provisioning via vphone's documented debs drop-in (black-box surface).

~/.vphone/debs/*.deb files are dpkg-installed on first boot. Golden VM gets
the tools once; clones inherit the installed state.
"""

from __future__ import annotations

import urllib.request
from pathlib import Path
from typing import Protocol

from dokimos.config import DokimosConfig

DEBS_LIST = Path(__file__).parent.parent / "provisioning" / "debs.list"
REQUIRED_TOOLS = ("uiopen", "curl", "ldid", "uicache")


class DebError(Exception):
    pass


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


def stage_extra_debs(config: DokimosConfig, downloader: Downloader | None = None) -> list[Path]:
    assert config.vphone_root is not None
    downloader = downloader or UrlDownloader()
    cache = config.vphone_root / "debs"
    cache.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    for url in _urls():
        dest = cache / url.rsplit("/", 1)[-1]
        if not dest.exists():
            downloader.fetch(url, dest)
        if not dest.read_bytes().startswith(b"!<arch>"):
            raise DebError(f"{dest} is not a .deb (ar magic missing) — check the URL pin: {url}")
        staged.append(dest)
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
