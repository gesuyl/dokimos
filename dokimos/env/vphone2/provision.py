"""Provision the vphone 2.x host directly, in two tiers.

**Tier 1 — the Core Bundle.** Acquire ``VPhone.bundle`` (download + sha256 verify
if absent) so ``vphone-cli`` is on disk.

**Tier 2 — the host policy.** Give ``vphone-vm`` its AMFI admission by running the
bundle's own ``vphone-escalator allow`` when ``host preflight`` reports a block.
No launchpad app, no Developer Tools access and no execution-policy exception are
involved (see :mod:`dokimos.env.vphone2.host_policy`).

Both return a :class:`TierOutcome`: a *verified* pass, or a diagnosis naming the
exact unmet item and its fix. Same posture as the checks — never a false "ready".
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dokimos.env.vphone2 import bundle as bundle_mod
from dokimos.env.vphone2 import host_policy
from dokimos.env.vphone2.bundle import BUNDLES_ROOT, library_root
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.vphone import VphoneCLI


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
# Tier 1: the Core Bundle
# ---------------------------------------------------------------------------


def ensure_bundle_tier(
    version: str,
    *,
    repo: str = "Lakr233/vphone-cli",
    asset_url: str | None = None,
    root: Path = BUNDLES_ROOT,
    ensure: Callable[..., Path] = bundle_mod.ensure_bundle,
) -> TierOutcome:
    """Acquire ``VPhone.bundle`` <version> under ``root`` — download it if absent."""
    try:
        path = ensure(version, repo=repo, asset_url=asset_url, root=root)
    except (Vphone2Error, OSError) as exc:  # local FS errors are diagnoses too
        return TierOutcome(
            "bundle",
            False,
            f"could not acquire bundle {version}: {exc}",
            remediation=f"download VPhone-{version}.zip from {repo} releases",
        )
    return TierOutcome("bundle", True, f"bundle {version} at {path}")


# ---------------------------------------------------------------------------
# Tier 2: the host policy (AMFI admission)
# ---------------------------------------------------------------------------


def ensure_host_policy_tier(
    bundle: Path, cli: VphoneCLI, *, arm: Callable[..., str] = host_policy.arm_amfi
) -> TierOutcome:
    """Arrange the AMFI admission ``vphone-vm`` needs, without launchpad."""
    try:
        verdict = arm(bundle, cli)
    except (Vphone2Error, OSError) as exc:
        return TierOutcome(
            "host-policy",
            False,
            f"host policy failed: {exc}",
            remediation=f"sudo {bundle}/Contents/MacOS/vphone-escalator allow "
            f"{bundle}/Contents/MacOS/vphone-vm",
        )
    return TierOutcome(
        "host-policy", True, f"host admitted; preflight passed ({verdict.strip()[:60]})"
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def host_status(*, bundle_version: str | None, bundle_root: Path = BUNDLES_ROOT) -> ProvisionReport:
    """Read-only readiness: the Core Bundle is present on disk — reports, never acts.

    The AMFI host policy needs a live ``vphone-cli`` preflight, which ``vm status``
    runs separately (and only when verifying), so this reports the bundle tier.
    """
    if not bundle_version:
        return ProvisionReport(
            (
                TierOutcome(
                    "bundle",
                    False,
                    "no bundle version configured",
                    "set bundle_version in dokimos.toml or pass --bundle",
                ),
            )
        )
    bundle = bundle_mod.bundle_path(bundle_version, root=bundle_root)
    if not bundle_mod.bundle_executable(bundle, "vphone-cli").is_file():
        return ProvisionReport(
            (
                TierOutcome(
                    "bundle",
                    False,
                    f"bundle {bundle_version} is not installed at {bundle}",
                    "`dokimos vm setup` downloads the Core Bundle",
                ),
            )
        )
    return ProvisionReport((TierOutcome("bundle", True, f"bundle {bundle_version} at {bundle}"),))


def provision_host(
    *,
    bundle_version: str | None,
    repo: str = "Lakr233/vphone-cli",
    asset_url: str | None = None,
    root: Path = BUNDLES_ROOT,
) -> ProvisionReport:
    """Run the bundle tier, then the host-policy tier, stopping at the first blocker."""
    outcomes: list[TierOutcome] = []
    if not bundle_version:
        return ProvisionReport(
            (
                TierOutcome(
                    "bundle",
                    False,
                    "no bundle version configured",
                    "set bundle_version in dokimos.toml or pass --bundle",
                ),
            )
        )
    tier = ensure_bundle_tier(bundle_version, repo=repo, asset_url=asset_url, root=root)
    outcomes.append(tier)
    if not tier.ok:
        return ProvisionReport(tuple(outcomes))
    bundle = bundle_mod.bundle_path(bundle_version, root=root)
    cli = VphoneCLI(bundle, library_root=library_root())
    outcomes.append(ensure_host_policy_tier(bundle, cli))
    return ProvisionReport(tuple(outcomes))
