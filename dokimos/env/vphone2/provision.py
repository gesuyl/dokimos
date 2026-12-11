"""Provision the vphone 2.x host: tier 1 (the app + Host Setup) and tier 2 (the
Core Bundle).

**Tier 1 — the Launchpad app and its Host Setup.** Host Setup is Developer Tools
access plus the privileged helper, an SMJobBless daemon the *app* installs with
administrator authorization; ``vphone-launchpad-cli`` exposes no command for it.
So dokimos installs the app from the pinned release (into a user-writable
``~/Applications`` — no admin) and then *opens* it for the one Host Setup click,
polling ``status`` until the host reports ready. No sudo.

**Tier 2 — the Core Bundle.** Install the pinned release if it is absent, verify
it (the execution-policy exception and the host preflight — the AMFI remedy),
and make it the default (the pin).

Both return a :class:`TierOutcome`: a *verified* pass, or a diagnosis naming the
exact unmet item and its fix. Same posture as the checks — never a false "ready".
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dokimos.env.vphone2.cli import LaunchpadCLI, find_launchpad_cli
from dokimos.env.vphone2.errors import Vphone2Error

#: The pinned Launchpad app release. The ``-notarized`` asset unpacks to
#: ``vphone-launchpad.app``.
LAUNCHPAD_REPO = "Lakr233/vphone-cli"
LAUNCHPAD_VERSION = "2.19.0"
_APP_NAME = "vphone-launchpad.app"
_CLI_REL = Path("Contents") / "MacOS" / "vphone-launchpad-cli"


def release_url(repo: str = LAUNCHPAD_REPO, version: str = LAUNCHPAD_VERSION) -> str:
    return f"https://github.com/{repo}/releases/tag/{version}"


def asset_url(repo: str = LAUNCHPAD_REPO, version: str = LAUNCHPAD_VERSION) -> str:
    return (
        f"https://github.com/{repo}/releases/download/{version}/"
        f"vphone-launchpad-{version}-notarized.zip"
    )


@dataclass(frozen=True)
class TierOutcome:
    """One provisioning tier: a verified pass, or a diagnosis with the fix."""

    tier: str
    ok: bool
    detail: str
    remediation: str | None = None


@dataclass(frozen=True)
class ProvisionReport:
    outcomes: tuple[TierOutcome, ...]

    @property
    def ok(self) -> bool:
        return bool(self.outcomes) and all(o.ok for o in self.outcomes)

    @property
    def first_blocker(self) -> TierOutcome | None:
        return next((o for o in self.outcomes if not o.ok), None)


# ---------------------------------------------------------------------------
# Tier 1: the Launchpad app
# ---------------------------------------------------------------------------


def _download(url: str, dest: Path) -> None:
    urllib.request.urlretrieve(url, dest)  # noqa: S310 — a fixed https release URL


def _unzip_app(archive: Path, into: Path) -> Path:
    """Extract with ``ditto`` (keeps ``.app`` symlinks and exec bits) and return the app."""
    into.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["ditto", "-x", "-k", str(archive), str(into)], capture_output=True, text=True
    )
    if res.returncode != 0:
        raise Vphone2Error(
            "could not unpack the Launchpad app",
            diagnosis=res.stderr.strip()[:300] or f"ditto exited {res.returncode}",
        )
    apps = sorted(into.glob(f"**/{_APP_NAME}"))
    if not apps:
        raise Vphone2Error(
            f"the release asset did not contain {_APP_NAME}",
            diagnosis=f"looked under {into}",
        )
    return apps[0]


def install_launchpad_app(
    *,
    url: str,
    install_root: Path,
    find_cli: Callable[[], str | None] = find_launchpad_cli,
    download: Callable[[str, Path], None] = _download,
    unpack: Callable[[Path, Path], Path] = _unzip_app,
) -> Path:
    """Download and install ``vphone-launchpad.app`` under ``install_root``.

    Returns the installed ``vphone-launchpad-cli``. No admin: the target is a
    user-writable directory (``~/Applications`` by default).
    """
    existing = find_cli()
    if existing:
        return Path(existing)
    install_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dokimos-launchpad-") as tmp:
        archive = Path(tmp) / "launchpad.zip"
        download(url, archive)
        app = unpack(archive, Path(tmp) / "unpacked")
        dest = install_root / _APP_NAME
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(app, dest, symlinks=True)
    cli = dest / _CLI_REL
    if not cli.is_file():
        raise Vphone2Error("the installed app has no vphone-launchpad-cli", diagnosis=str(cli))
    return cli


def ensure_launchpad_app(
    *,
    repo: str = LAUNCHPAD_REPO,
    version: str = LAUNCHPAD_VERSION,
    url: str | None = None,
    install_root: Path | None = None,
    find_cli: Callable[[], str | None] = find_launchpad_cli,
    install: Callable[[], Path] | None = None,
) -> TierOutcome:
    existing = find_cli()
    if existing:
        return TierOutcome("launchpad-app", True, f"vphone-launchpad at {existing}")
    root = install_root or Path.home() / "Applications"
    installer = install or (
        lambda: install_launchpad_app(
            url=url or asset_url(repo, version), install_root=root, find_cli=find_cli
        )
    )
    try:
        path = installer()
    except (Vphone2Error, OSError) as exc:
        return TierOutcome(
            "launchpad-app",
            False,
            f"could not install vphone-launchpad: {exc}",
            remediation=(
                f"download {release_url(repo, version)}, unzip it, and move {_APP_NAME} into {root}"
            ),
        )
    return TierOutcome("launchpad-app", True, f"installed vphone-launchpad at {path}")


def _open_launchpad() -> None:
    """Bring the Launchpad up so the user can finish Host Setup."""
    subprocess.run(["open", "-a", "vphone-launchpad"], check=False)


def ensure_host_setup(
    cli: LaunchpadCLI,
    *,
    timeout: float = 300.0,
    interval: float = 3.0,
    sleep: Callable[[float], None] = time.sleep,
    open_app: Callable[[], None] | None = None,
) -> TierOutcome:
    """Verify Host Setup; if unmet, open the app for the one click and poll."""
    status = cli.status()
    if status.host_gap is None:
        return TierOutcome("host-setup", True, f"host ready; helper {status.helper}")
    (open_app or _open_launchpad)()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sleep(interval)
        try:
            status = cli.status()
        except Vphone2Error:
            continue
        if status.host_gap is None:
            return TierOutcome("host-setup", True, "Host Setup completed")
    return TierOutcome(
        "host-setup",
        False,
        f"Host Setup is still incomplete ({status.host_gap})",
        remediation=(
            "open vphone-launchpad, finish Host Setup (allow Developer Tools access "
            "and install the privileged helper), then re-run"
        ),
    )


# ---------------------------------------------------------------------------
# Tier 2: the Core Bundle
# ---------------------------------------------------------------------------


def ensure_bundle(cli: LaunchpadCLI, version: str) -> TierOutcome:
    """Install the pinned Core Bundle if absent, then verify and default it.

    ``bundle verify`` runs **every** time, not only after an install: it adds the
    execution-policy exception and re-arms the ``vphone-vm`` AMFI allowlist. That
    allowlist is an in-memory patch to ``amfid`` (the escalator changes one byte
    in its heap) and is lost when ``amfid`` restarts — a reboot, or an app
    reinstall. So a bundle that is already installed *and* the default can still
    be blocked by AMFI ("AMFI blocked vphone-vm") until it is re-verified, which
    is why this cannot be skipped on the installed-and-default fast path.
    """
    try:
        if version not in cli.bundle_versions():
            cli.bundle_install_release(version)
        cli.bundle_verify(version)
        cli.bundle_set_default(version)
    except Vphone2Error as exc:
        return TierOutcome(
            "bundle",
            False,
            f"could not provision bundle {version}: {exc}",
            remediation=(
                f"vphone-launchpad-cli bundle install-release {version} && "
                f"vphone-launchpad-cli bundle verify {version} && "
                f"vphone-launchpad-cli bundle set-default {version}"
            ),
        )
    return TierOutcome("bundle", True, f"bundle {version} installed, verified and default")


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def host_status(
    *,
    bundle_version: str | None,
    cli: LaunchpadCLI | None = None,
    find_cli: Callable[[], str | None] = find_launchpad_cli,
) -> ProvisionReport:
    """Read-only readiness for tiers 1 and 2 — reports, never acts."""
    outcomes: list[TierOutcome] = []
    app_cli = find_cli()
    outcomes.append(
        TierOutcome(
            "launchpad-app",
            bool(app_cli),
            f"vphone-launchpad at {app_cli}" if app_cli else "vphone-launchpad is not installed",
            None if app_cli else "`dokimos vm setup` downloads and installs it",
        )
    )
    if not app_cli:
        return ProvisionReport(tuple(outcomes))

    session = cli or LaunchpadCLI()
    try:
        status = session.status()
    except Vphone2Error as exc:
        outcomes.append(
            TierOutcome(
                "host-setup", False, f"launchpad status failed: {exc}", "open vphone-launchpad"
            )
        )
        return ProvisionReport(tuple(outcomes))
    gap = status.host_gap
    outcomes.append(
        TierOutcome(
            "host-setup",
            gap is None,
            f"host ready; helper {status.helper}"
            if gap is None
            else f"Host Setup incomplete ({gap})",
            None if gap is None else "open vphone-launchpad and finish Host Setup",
        )
    )
    if gap is not None:
        return ProvisionReport(tuple(outcomes))

    if bundle_version:
        try:
            installed = session.bundle_versions()
        except Vphone2Error as exc:
            outcomes.append(TierOutcome("bundle", False, f"bundle list failed: {exc}", None))
            return ProvisionReport(tuple(outcomes))
        pinned = bundle_version in installed and status.default_bundle == bundle_version
        outcomes.append(
            TierOutcome(
                "bundle",
                pinned,
                f"bundle {bundle_version} is installed and default"
                if pinned
                else (
                    f"bundle {bundle_version} is not pinned "
                    f"(installed: {sorted(installed) or 'none'}; default {status.default_bundle})"
                ),
                None if pinned else f"`dokimos vm create --bundle {bundle_version}`",
            )
        )
    return ProvisionReport(tuple(outcomes))


def provision_host(
    *,
    bundle_version: str | None,
    repo: str = LAUNCHPAD_REPO,
    version: str = LAUNCHPAD_VERSION,
    asset: str | None = None,
    install_root: Path | None = None,
    cli: LaunchpadCLI | None = None,
    find_cli: Callable[[], str | None] = find_launchpad_cli,
    install: Callable[[], Path] | None = None,
    open_app: Callable[[], None] | None = None,
    host_timeout: float = 300.0,
    host_interval: float = 3.0,
    sleep: Callable[[float], None] = time.sleep,
) -> ProvisionReport:
    """Run tier 1 then tier 2, stopping at the first unmet tier.

    Tier 1: ensure the app, then ensure Host Setup. Tier 2: ensure the bundle.
    """
    outcomes: list[TierOutcome] = []
    app = ensure_launchpad_app(
        repo=repo,
        version=version,
        url=asset,
        install_root=install_root,
        find_cli=find_cli,
        install=install,
    )
    outcomes.append(app)
    if not app.ok:
        return ProvisionReport(tuple(outcomes))

    session = cli or LaunchpadCLI()
    setup = ensure_host_setup(
        session, timeout=host_timeout, interval=host_interval, sleep=sleep, open_app=open_app
    )
    outcomes.append(setup)
    if not setup.ok:
        return ProvisionReport(tuple(outcomes))

    if bundle_version:
        bundle = ensure_bundle(session, bundle_version)
        outcomes.append(bundle)
    return ProvisionReport(tuple(outcomes))
