"""Preflight result model plus the host probes that fill it, via a CommandRunner.

vphone 2.x posture: the **Launchpad** app owns the privileged helper and the Core
Bundle. There is no bare `vphone-cli`, no AMFI/amfidont dance and no SSH relay,
so the probes check the 2.x surface (`vphone-launchpad-cli status` + a bundle
pin) plus the host settings vphone still needs (SIP, research guests, boot-args).
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from dokimos.host.runner import CommandRunner

if TYPE_CHECKING:
    from dokimos.env.vphone2.cli import LaunchpadStatus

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

_SYSCTL = "/usr/sbin/sysctl"
_SW_VERS = "/usr/bin/sw_vers"
_SYSTEM_PROFILER = "/usr/sbin/system_profiler"
_ID = "/usr/bin/id"
_DEFAULTS = "/usr/bin/defaults"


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


def _first_field(text: str, field: str) -> str | None:
    for line in text.splitlines():
        # system_profiler indents its fields; match leading-whitespace-tolerant
        if line.lstrip().startswith(f"{field}:"):
            return line.split(":", 1)[1].strip()
    return None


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
    return CheckResult("macos", "fail", f"macOS {version}", "macOS 15+ required by vphone")


def _probe_launchpad(status: LaunchpadStatus | None, error: Exception | None) -> CheckResult:
    """The 2.x posture: the Launchpad host is ready and its helper is running."""
    if status is None:
        detail = f"{type(error).__name__}: {error}" if error else "no status"
        return CheckResult(
            "vphone-launchpad",
            "fail",
            f"launchpad status unavailable ({detail})",
            "`dokimos vm setup` installs vphone-launchpad and finishes Host Setup",
        )
    if not status.host_ready:
        return CheckResult(
            "vphone-launchpad",
            "fail",
            "host not ready",
            "Finish Host Setup in Launchpad (Developer Tools access + helper)",
        )
    if not status.helper_ready:
        return CheckResult(
            "vphone-launchpad",
            "fail",
            f"helper {status.helper!r}",
            "Finish Host Setup in Launchpad; the privileged helper is required",
        )
    if not status.bundle_ready or not status.default_bundle:
        return CheckResult(
            "vphone-launchpad",
            "warn",
            f"bundle {status.default_bundle!r} not ready",
            "Download/install a VPhone.bundle in Launchpad",
        )
    return CheckResult(
        "vphone-launchpad",
        "pass",
        f"host ready; helper {status.helper}",
    )


def _probe_bundle_pin(status: LaunchpadStatus | None, expected: str | None) -> CheckResult:
    """Pin the Core Bundle version so a silent upgrade cannot move the floor."""
    installed = status.default_bundle if status is not None else None
    if installed is None:
        return CheckResult(
            "bundle-pin", "unknown", "bundle version unknown (launchpad unavailable)"
        )
    if expected is None:
        return CheckResult("bundle-pin", "pass", f"bundle {installed} (unpinned)")
    if installed != expected:
        return CheckResult(
            "bundle-pin",
            "warn",
            f"bundle {installed}, pin expects {expected}",
            f"vphone-launchpad-cli bundle set-default {expected}",
        )
    return CheckResult("bundle-pin", "pass", f"bundle {installed} (matches the pin)")


def _sip_field(out: str, label: str) -> str | None:
    """The value on ``label:`` in ``csrutil status`` output, lowercased, or None.

    Matches the whole ``label:`` line rather than a substring: ``csrutil`` prints
    a ``Configuration:`` breakdown where ``Apple Internal: disabled`` appears even
    on a stock host, so a bare ``"disabled" in out`` would pass a locked-down Mac.
    """
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(label):
            return stripped.split(":", 1)[1].strip().lower()
    return None


def _sip_state(out: str) -> str | None:
    value = _sip_field(out, "system integrity protection status:")
    if value is None:
        return None
    return value.rstrip(".").split()[0] if value else None


def _probe_sip(runner: CommandRunner) -> CheckResult:
    csrutil = _resolve_csrutil()
    if csrutil is None:
        return _csrutil_unresolved("sip")
    out = runner.run([csrutil, "status"]).stdout
    state = _sip_state(out)
    debugging = _sip_field(out, "debugging restrictions:")
    # The vphone floor (docs, "Option A") is SIP on with debugging restrictions
    # relaxed; Option B accepts SIP fully disabled. The first line reads
    # "unknown (Custom Configuration)" in the Option A case — that is macOS's
    # wording, not a failed check.
    if debugging == "disabled":
        return CheckResult(
            "sip",
            "pass",
            "SIP custom configuration — debugging restrictions disabled (the vphone floor)",
        )
    if state == "disabled":
        return CheckResult("sip", "pass", "SIP disabled")
    if state is None and debugging is None:
        first = out.strip().splitlines()[0] if out.strip() else "no output"
        return CheckResult("sip", "unknown", first[:120], None)
    return CheckResult(
        "sip",
        "fail",
        f"SIP {state or 'configuration'} — debugging restrictions not relaxed",
        "Recovery OS: csrutil enable --without debug (vphone documented floor)",
    )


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
    detail = f"kern.bootargs={current!r}" if current else "(none)"
    if "amfi_get_out_of_my_way" in current:
        return CheckResult(
            "boot-args",
            "warn",
            detail,
            "AMFI fully disabled via boot-arg; prefer the Launchpad helper's allowlist",
        )
    return CheckResult("boot-args", "pass", detail)


def _terminal_exempt() -> bool:
    """TN3179 exempts command-line tools run from Terminal or over SSH.

    macOS decides the exemption by the *responsible* process; a tool spawned by
    Terminal or an SSH session is covered. There is no supported query for it, so
    the launch context is the best available proxy: Terminal variants and sshd
    both set these.
    """
    return any(os.environ.get(name) for name in ("SSH_CONNECTION", "SSH_TTY", "TERM_PROGRAM"))


def _probe_local_network(
    runner: CommandRunner,
    *,
    frida_deep: bool,
    terminal_exempt: bool | None = None,
) -> CheckResult:
    """Advisory, and only when it can actually bite.

    Local Network Privacy gates host-initiated *outbound* connections to the
    subnet (TN3179). Dokimos' default host↔guest paths never do that: the control
    plane is a UNIX socket, and the proxy capture is guest→host (accepting inbound
    needs no privilege). Only Frida deep mode dials ``guest_ip:27042`` from the
    host, so that is the one case worth warning about. Root, a configured subnet
    exemption and a Terminal/SSH launch are all exempt, so they pass silently.
    """
    if terminal_exempt is None:
        terminal_exempt = _terminal_exempt()
    uid = runner.run([_ID, "-u"]).stdout.strip()
    if uid == "0":
        return CheckResult(
            "local-network", "pass", "running as root — exempt from Local Network Privacy"
        )
    if terminal_exempt:
        return CheckResult(
            "local-network",
            "pass",
            "launched from Terminal/SSH — exempt from Local Network Privacy",
        )
    res = runner.run([_DEFAULTS, "read", "com.apple.network.local-network"])
    text = (res.stdout or "") + (res.stderr or "")
    if "192.168.64" in text or "LocalNetworkAddresses" in text:
        return CheckResult("local-network", "pass", "Local Network subnet exemption configured")
    if not frida_deep:
        return CheckResult(
            "local-network",
            "pass",
            "no Local Network exemption, but nothing dials the guest (Frida deep mode is off)",
        )
    return CheckResult(
        "local-network",
        "warn",
        "not root, not Terminal/SSH, and no Local Network subnet exemption — Frida deep "
        "mode cannot reach the guest (not TCC; tccutil/MDM cannot change it)",
        "exempt the VM subnet: sudo defaults write com.apple.network.local-network "
        'AllowedEthernetLocalNetworkAddresses -array "192.168.64.0/24" (and the WiFi key), then '
        "reboot; OR run as root / as a system LaunchDaemon; OR launch from Terminal/SSH.",
    )


def run_preflight(
    runner: CommandRunner,
    *,
    expected_bundle_version: str | None = None,
    frida_deep: bool = False,
    terminal_exempt: bool | None = None,
) -> PreflightReport:
    from dokimos.env.vphone2 import LaunchpadCLI

    try:
        status: LaunchpadStatus | None = LaunchpadCLI(runner=runner).status()
        status_error: Exception | None = None
    except Exception as exc:  # noqa: BLE001 — an unavailable Launchpad is a diagnosis, not a raise
        status, status_error = None, exc

    probes: list[Callable[[], CheckResult]] = [
        lambda: _probe_arch(runner),
        lambda: _probe_macos(runner),
        lambda: _probe_launchpad(status, status_error),
        lambda: _probe_bundle_pin(status, expected_bundle_version),
        lambda: _probe_sip(runner),
        lambda: _probe_research_guests(runner),
        lambda: _probe_boot_args(runner),
        lambda: _probe_local_network(
            runner, frida_deep=frida_deep, terminal_exempt=terminal_exempt
        ),
    ]
    return PreflightReport(tuple(probe() for probe in probes))
