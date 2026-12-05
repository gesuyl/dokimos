"""Preflight result model plus the host probes that fill it, via a CommandRunner."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

Status = Literal["pass", "fail", "warn", "unknown"]
Verdict = Literal["ok", "degraded", "blocked"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str
    remediation: str | None = None


@dataclass(frozen=True)
class PreflightReport:
    results: tuple[CheckResult, ...]

    @property
    def verdict(self) -> Verdict:
        statuses = {r.status for r in self.results}
        if "fail" in statuses:
            return "blocked"
        if statuses & {"warn", "unknown"}:
            return "degraded"
        return "ok"


# ---------------------------------------------------------------------------
# Probes. Every host interaction goes through the injected CommandRunner.
# ---------------------------------------------------------------------------

import shutil  # noqa: E402
from collections.abc import Callable  # noqa: E402

from dokimos.host.runner import CommandRunner  # noqa: E402

DEFAULT_SSH = "/usr/bin/ssh"
_SYSCTL = "/usr/sbin/sysctl"
_SW_VERS = "/usr/bin/sw_vers"
_SYSTEM_PROFILER = "/usr/sbin/system_profiler"


def _resolve_csrutil() -> str | None:
    """Resolve csrutil like vphone's own scripts do: PATH first, /usr/bin fallback.

    /usr/sbin/csrutil does not exist on stock macOS; a missing tool must never
    raise out of a probe — callers turn None into an `unknown` result.
    """
    return shutil.which("csrutil") or shutil.which("csrutil", path="/usr/bin")


def _csrutil_unresolved(name: str) -> CheckResult:
    return CheckResult(
        name,
        "unknown",
        "csrutil not found on PATH or at /usr/bin/csrutil",
        "csrutil ships with macOS; run dokimos on a stock macOS host",
    )


def _probe_arch(runner: CommandRunner) -> CheckResult:
    machine = runner.run([_SYSCTL, "-n", "hw.machine"]).stdout.strip()
    if machine != "arm64":
        return CheckResult("arch", "fail", f"hw.machine={machine!r}", "Apple Silicon required")
    vmm = runner.run([_SYSCTL, "-n", "kern.hv_vmm_present"]).stdout.strip()
    if vmm == "1":
        return CheckResult(
            "arch",
            "fail",
            "nested VM host (kern.hv_vmm_present=1)",
            "Run on bare metal; Virtualization.framework guests cannot nest",
        )
    model = runner.run([_SYSTEM_PROFILER, "SPHardwareDataType"]).stdout
    return CheckResult(
        "arch", "pass", f"arm64 ({_first_field(model, 'Model Name') or 'unknown model'})"
    )


def _probe_macos(runner: CommandRunner) -> CheckResult:
    version = runner.run([_SW_VERS, "-productVersion"]).stdout.strip()
    try:
        major = int(version.split(".")[0])
    except ValueError:
        return CheckResult("macos", "unknown", f"unparsed version {version!r}", None)
    if major >= 15:
        return CheckResult("macos", "pass", f"macOS {version}")
    return CheckResult("macos", "fail", f"macOS {version}", "macOS 15+ required by vphone-cli")


def _probe_vphone_cli(
    runner: CommandRunner, binary: str | None, expected_version: str | None
) -> CheckResult:
    path = binary or shutil.which("vphone-cli")
    if not path:
        return CheckResult(
            "vphone-cli",
            "fail",
            "not found on PATH",
            "brew install zqxwce/tap/vphone-cli",
        )
    # vphone-cli has no --version flag; --help is the launchability probe its
    # own preflight script uses, and the version comes from brew (where the
    # pin is enforced).
    try:
        res = runner.run([path, "--help"], timeout=15)
    except TimeoutError:
        return CheckResult(
            "vphone-cli",
            "fail",
            f"{path} --help hung for 15s (amfid likely stopped mid-validation)",
            _SUPERVISOR_FIX,
        )
    if res.returncode in (-9, 137):
        return CheckResult(
            "vphone-cli",
            "fail",
            f"{path} killed on launch (rc {res.returncode})",
            "AMFI blocked the signed binary — start the amfidont allowlisting daemon "
            "(brew installs: `vphone-amfidont`; source checkouts: vphone-cli's "
            "scripts/start_amfidont_for_vphone.sh)",
        )
    if res.returncode != 0:
        return CheckResult(
            "vphone-cli",
            "fail",
            f"--help exited {res.returncode}: {res.stderr.strip()[:200]}",
            None,
        )
    # Bare-token query is ambiguous when a cask exists in several taps (the
    # local pin-tap setup); the token-less listing never is.
    brew = runner.run(["brew", "list", "--cask", "--versions"])
    version = "unknown"
    if brew.returncode == 0:
        for line in brew.stdout.splitlines():
            fields = line.split()
            if fields[:1] == ["vphone-cli"] and len(fields) >= 2:
                version = fields[-1]
                break
    if expected_version is not None and version != "unknown" and version != expected_version:
        return CheckResult(
            "vphone-cli",
            "warn",
            f"version {version}, pin expects {expected_version}",
            f"brew pin vphone-cli to {expected_version}",
        )
    label = version if version != "unknown" else "version unknown (not brew-installed)"
    return CheckResult("vphone-cli", "pass", f"{label} at {path} (launchable)")


def _probe_sip(runner: CommandRunner) -> CheckResult:
    csrutil = _resolve_csrutil()
    if csrutil is None:
        return _csrutil_unresolved("sip")
    out = runner.run([csrutil, "status"]).stdout
    if "disabled" in out:
        return CheckResult("sip", "pass", out.strip().splitlines()[0])
    if "enabled" in out:
        return CheckResult(
            "sip",
            "fail",
            "SIP enabled",
            "Recovery OS: csrutil enable --without debug (vphone-cli documented floor)",
        )
    return CheckResult("sip", "unknown", out.strip()[:120], None)


def _probe_research_guests(runner: CommandRunner) -> CheckResult:
    csrutil = _resolve_csrutil()
    if csrutil is None:
        return _csrutil_unresolved("research-guests")
    res = runner.run([csrutil, "allow-research-guests", "status"])
    out = res.stdout
    if "Pick a macOS installation" in out + res.stderr:
        return CheckResult(
            "research-guests",
            "unknown",
            "multiple macOS installs; interactive prompt",
            "Re-run csrutil allow-research-guests status manually in Recovery",
        )
    if "enabled" in out:
        return CheckResult("research-guests", "pass", "enabled")
    if "disabled" in out:
        return CheckResult(
            "research-guests",
            "fail",
            "disabled",
            "Recovery OS: csrutil allow-research-guests enable",
        )
    return CheckResult(
        "research-guests", "unknown", f"rc={res.returncode} {out.strip()[:120]}", None
    )


def _probe_boot_args(runner: CommandRunner) -> CheckResult:
    current = runner.run([_SYSCTL, "-n", "kern.bootargs"]).stdout.strip()
    detail = f"kern.bootargs={current!r}"
    if "amfi_get_out_of_my_way" in current:
        return CheckResult(
            "boot-args",
            "warn",
            detail,
            "AMFI fully disabled via boot-arg; prefer amfidont allowlisting",
        )
    return CheckResult("boot-args", "pass", detail)


_ID = "/usr/bin/id"
_DEFAULTS = "/usr/bin/defaults"


def _probe_local_network(runner: CommandRunner) -> CheckResult:
    """Advisory: macOS Local Network Privacy can block VM SSH with EHOSTUNREACH.

    It is NOT TCC (tccutil/MDM cannot change it); it exempts processes running
    as root, launchd daemons (not agents), and command-line tools run from
    Terminal/SSH. This probe only reads state — it never mutates the host.
    """
    uid = runner.run([_ID, "-u"]).stdout.strip()
    if uid == "0":
        return CheckResult(
            "local-network", "pass", "running as root — exempt from Local Network Privacy"
        )
    res = runner.run([_DEFAULTS, "read", "com.apple.network.local-network"])
    text = (res.stdout or "") + (res.stderr or "")
    if "192.168.64" in text or "LocalNetworkAddresses" in text:
        return CheckResult("local-network", "pass", "Local Network subnet exemption configured")
    return CheckResult(
        "local-network",
        "warn",
        "this process is not root and no Local Network subnet exemption is set — VM SSH may "
        "fail with EHOSTUNREACH (not TCC; tccutil/MDM cannot change it)",
        "exempt the VM subnet: sudo defaults write com.apple.network.local-network "
        'AllowedEthernetLocalNetworkAddresses -array "192.168.64.0/24" (and the WiFi key), then '
        "reboot; OR run as root / as a system LaunchDaemon; OR launch from Terminal/SSH. See "
        "docs/host-local-network-privacy.md.",
    )


_ASKPASS_HELPER = Path(__file__).resolve().parents[2] / "scripts" / "askpass.sh"


def _probe_guest_transport(runner: CommandRunner) -> CheckResult:
    """Report whether the Local Network Privacy relay fallback is available."""
    ssh = shutil.which("ssh") or DEFAULT_SSH
    if not (Path(ssh).exists() and Path("/usr/bin/nc").exists()):
        return CheckResult(
            "guest-transport",
            "warn",
            "Apple ssh/nc not found — the guest relay fallback is unavailable",
            "Install the Xcode command-line tools so /usr/bin/ssh and /usr/bin/nc exist.",
        )
    if Path(_ASKPASS_HELPER).is_file():
        return CheckResult(
            "guest-transport",
            "pass",
            f"relay fallback available (Apple ssh + {_ASKPASS_HELPER.name})",
        )
    if shutil.which("sshpass"):
        return CheckResult(
            "guest-transport", "pass", "relay fallback available (Apple ssh + sshpass)"
        )
    return CheckResult(
        "guest-transport",
        "warn",
        "no askpass helper and no sshpass — if Local Network Privacy blocks the direct guest path, "
        "the relay cannot engage",
        "Ship scripts/askpass.sh (OpenSSH >= 8.4), or install sshpass.",
    )


def _cli_probe_path(binary: str | None) -> str | None:
    """The vphone-cli bundle binary itself — same app-bundle resolution as the
    carried-patch guard. The amfidont probe exec's THIS (macOS-platform,
    ad-hoc + entitlements: exactly the AMFIPathValidator_macos path amfidont
    serves), never vphoned.signed — that is the GUEST daemon (iOS-platform,
    deployed inside the VM; its host exec always dies -413 on the _ios
    validator, covered or not — as a probe it was a constant, not a signal)."""
    if not binary:
        return None
    p = Path(binary).resolve()
    for parent in p.parents:
        if parent.suffix == ".app":
            cand = parent / "Contents/MacOS/vphone-cli"
            return str(cand) if cand.is_file() else None
    return None


_SUPERVISOR_FIX = (
    "Run `sudo -b scripts/amfidont_supervisor.sh` — the self-healing "
    "supervisor rebuilds amfidont and verifies delivery."
)


def _probe_amfidont(runner: CommandRunner, binary: str | None) -> CheckResult:
    """Check that amfidont is present and the macOS vphone launcher can run."""
    # Match the daemon invocation so the supervisor process itself cannot qualify.
    res = runner.run(["/usr/bin/pgrep", "-fl", "amfidont --spoof-apple"])
    if res.returncode == 0 and "amfidont --spoof-apple" in res.stdout:
        pid = res.stdout.splitlines()[0].split()[0]
        stat = runner.run(["ps", "-o", "stat=", "-p", pid]).stdout.strip()
        if stat[:1] in ("T", "Z"):
            return CheckResult(
                "amfidont",
                "fail",
                f"pid {pid} STAT {stat!r} — exists but delivers nothing",
                "amfidont is suspended/dead — " + _SUPERVISOR_FIX,
            )
        probe = _cli_probe_path(binary)
        if probe is not None:
            try:
                execres = runner.run([probe, "--help"], timeout=5)
            except TimeoutError:
                # vphone-cli --help exits promptly; a hang means the exec is
                # stuck against a stopped amfid — treated as broken, never
                # a crash of preflight.
                return CheckResult(
                    "amfidont",
                    "fail",
                    f"pid {pid} STAT {stat} but the vphone-cli probe hung "
                    "(amfid likely stopped mid-validation)",
                    _SUPERVISOR_FIX,
                )
            if execres.returncode in (-9, 137):
                return CheckResult(
                    "amfidont",
                    "fail",
                    f"pid {pid} STAT {stat} but the vphone-cli probe was "
                    f"killed (rc {execres.returncode}) — coverage not delivering",
                    "Liveness is not health — " + _SUPERVISOR_FIX,
                )
            return CheckResult(
                "amfidont",
                "pass",
                f"pid {pid} STAT {stat} — vphone-cli probe rc={execres.returncode}",
            )
        return CheckResult("amfidont", "pass", f"pid {pid} STAT {stat} (probe unavailable)")
    return CheckResult(
        "amfidont",
        "unknown",
        "amfidont daemon not detected",
        _SUPERVISOR_FIX + "; it folds in the waker churn and keeps amfidont "
        "healthy without manual pkill gymnastics",
    )


# The validated VM floor requires the 1.0.12-era rpcserver_ios.
_CARRIED_RPCSERVER_SHA = "ec144ab22f36032689d7bbcd0bd5174a2b8beb270fa4ac7e334e70546f5a1059"
_BROKEN_RPCSERVER_SHA = "4e2b6e349faedcad08bd2487944c556ccf47f31dfe5a10c546ed655bf7cd3fad"


def _carried_patch_path(binary: str | None) -> Path | None:
    """cfw_dev/rpcserver_ios inside the vphone-cli app bundle, derived from
    the binary — no hardcoded install locations. None when not an app bundle."""
    if not binary:
        return None
    p = Path(binary).resolve()
    for parent in p.parents:
        if parent.suffix == ".app":
            cand = parent / "Contents/Resources/scripts/resources/cfw_dev/rpcserver_ios"
            return cand if cand.is_file() else None
    return None


def _probe_vphone_patch(runner: CommandRunner, binary: str | None) -> CheckResult:
    path = _carried_patch_path(binary or shutil.which("vphone-cli"))
    if path is None:
        return CheckResult(
            "vphone-patch",
            "unknown",
            "carried rpcserver_ios not found next to the vphone binary",
            "Source/non-bundle vphone-cli installs are not patch-guarded; "
            "see the VM requirements in README.md",
        )
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest == _CARRIED_RPCSERVER_SHA:
        return CheckResult(
            "vphone-patch",
            "pass",
            f"sha256 {digest[:12]} — 1.0.12-era rpcserver_ios (native on the "
            "rolled-back 1.0.12 cask; TEMPORARY guard)",
        )
    if digest == _BROKEN_RPCSERVER_SHA:
        return CheckResult(
            "vphone-patch",
            "fail",
            f"sha256 {digest[:12]} — the 1.0.13 rpcserver_ios that breaks first boot",
            "restore the compatible vphone-cli build described in README.md",
        )
    return CheckResult(
        "vphone-patch",
        "warn",
        f"sha256 {digest[:12]} — unrecognized rpcserver_ios build",
        "If an upstream release fixed first boot: verify on a clone, update "
        "_CARRIED_RPCSERVER_SHA, and drop the carried patch + this probe "
        "(see the VM requirements in README.md)",
    )


def _first_field(text: str, field: str) -> str | None:
    for line in text.splitlines():
        # system_profiler indents its fields; match leading-whitespace-tolerant
        if line.lstrip().startswith(f"{field}:"):
            return line.split(":", 1)[1].strip()
    return None


def run_preflight(
    runner: CommandRunner,
    *,
    vphone_binary: str | None = None,
    expected_vphone_version: str | None = None,
) -> PreflightReport:
    probes: list[Callable[[], CheckResult]] = [
        lambda: _probe_arch(runner),
        lambda: _probe_macos(runner),
        lambda: _probe_vphone_cli(runner, vphone_binary, expected_vphone_version),
        lambda: _probe_sip(runner),
        lambda: _probe_research_guests(runner),
        lambda: _probe_boot_args(runner),
        lambda: _probe_amfidont(runner, vphone_binary),
        lambda: _probe_vphone_patch(runner, vphone_binary),
        lambda: _probe_local_network(runner),
        lambda: _probe_guest_transport(runner),
    ]
    results = [probe() for probe in probes]
    _cross_point(results)
    return PreflightReport(tuple(results))


def _cross_point(results: list[CheckResult]) -> None:
    """Link the two amfidont-related failures so neither is diagnosed alone."""
    by_name = {r.name: i for i, r in enumerate(results)}
    launch_i, amfi_i = by_name.get("vphone-cli"), by_name.get("amfidont")
    if launch_i is None or amfi_i is None:
        return
    launch, amfi = results[launch_i], results[amfi_i]
    if not (launch.status == "fail" and amfi.status == "fail"):
        return
    if "rc -9" in launch.detail and "suspended" in (amfi.remediation or ""):
        results[launch_i] = replace(
            launch,
            remediation=(launch.remediation or "") + " — check the amfidont row",
        )
        results[amfi_i] = replace(
            amfi,
            remediation=(amfi.remediation or "") + " — this is why vphone-cli launches die rc -9",
        )
