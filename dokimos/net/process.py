"""Start or adopt mitmdump with Dokimos’s addon."""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dokimos.net.ca import ensure_confdir
from dokimos.net.control import MitmController

# Package-relative and absolute: the console script runs from any cwd, and a
# cwd-relative addon path would hand mitmdump a nonexistent script.
ADDON = str(Path(__file__).with_name("addon_script.py"))

_KILL_GRACE_SECONDS = 5.0

# Bypass interception for Apple services. See https://support.apple.com/en-us/101555.
APPLE_IGNORE_HOSTS: tuple[str, ...] = (
    r"^(.+\.)?apple\.com:",
    r"^(.+\.)?apple\.com\.edgesuite\.net:",
    r"^(.+\.)?itunes\.com:",
    r"^(.+\.)?icloud\.com:",
    r"^(.+\.)?icloud\.com\.cn:",
    r"^(.+\.)?icloud-content\.com:",
    r"^(.+\.)?mzstatic\.com:",
    r"^(.+\.)?cdn-apple\.com:",
    r"^(.+\.)?apple-cloudkit\.com:",
    r"^(.+\.)?apple-livephotoskit\.com:",
    r"^(.+\.)?apple-mapkit\.com:",
    r"^(.+\.)?apple-dns\.net:",
    r"^(.+\.)?apzones\.com:",
    r"^(.+\.)?axm-usercontent-apple\.com:",
    r"^(.+\.)?appleschoolcontent\.com:",
    r"^(.+\.)?vertexsmb\.com:",
    r"^token\.safebrowsing\.apple:",
    r"^app-site-association\.networking\.apple:",
    r"^apple-relay\.cloudflare\.com:",
    r"^apple-relay\.fastly-edge\.com:",
    r"^([a-z0-9-]+\.)?digicert\.(com|cn):",
)


def _mitm_argv(listen_port: int, confdir: Path, upstream: str | None = None) -> list[str]:
    argv = [
        "mitmdump",
        "-s",
        ADDON,
        "--listen-port",
        str(listen_port),
    ]
    if upstream:
        # Regular mode + an upstream proxy: mitmproxy still terminates TLS with
        # the guest (our CA), and forwards to the upstream tool (Burp) for
        # interactive tamper/replay/scan.
        argv += ["--mode", f"upstream:{upstream}"]
    argv += [
        "--set",
        "connection_strategy=lazy",
        "--set",
        "ignore_hosts=" + ",".join(APPLE_IGNORE_HOSTS),
        "--set",
        f"confdir={confdir}",
    ]
    return argv


def local_identity() -> str:
    """Addon identity re-derived host-side (same recipe as addon_script.IDENTITY)."""
    return hashlib.sha256(Path(ADDON).read_bytes()).hexdigest()[:16]


def start_mitm(
    log_path: Path, listen_port: int, control_port: int, confdir: Path, upstream: str | None = None
) -> subprocess.Popen:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "DOKIMOS_CONTROL_PORT": str(control_port),
        "DOKIMOS_PROXY_PORT": str(listen_port),
    }
    log = log_path.open("wb")
    proc = subprocess.Popen(
        _mitm_argv(listen_port, confdir, upstream),
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    return proc


def _controller_for(port: int) -> MitmController:
    return MitmController(f"http://127.0.0.1:{port}")


def _mitmdump_available() -> bool:
    return shutil.which("mitmdump") is not None


def _probe_health(controller: MitmController, timeout: float) -> dict | None:
    """Probe /health under a hard deadline. A wedged control API (accepts the
    connection, then silence) must not stall the pipeline past probe_timeout —
    the controller's own urlopen timeout is longer and deliberately so for
    real traffic queries."""
    outcome: dict | None = None

    def _call() -> None:
        nonlocal outcome
        try:
            outcome = controller.health()
        except Exception:  # down is down, whatever the error says
            outcome = None

    probe = threading.Thread(target=_call, daemon=True)
    probe.start()
    probe.join(timeout)
    return outcome


def _probe_flows(controller: MitmController, timeout: float) -> list | None:
    """Check that the flow endpoint responds within a deadline."""
    outcome: list | None = None

    def _call() -> None:
        nonlocal outcome
        try:
            outcome = controller.flows(limit=1)
        except Exception:  # dead store / dead endpoint: down is down
            outcome = None

    probe = threading.Thread(target=_call, daemon=True)
    probe.start()
    probe.join(timeout)
    return outcome


def _wait_control_ready(controller: MitmController, timeout: float = 15.0) -> None:
    """Block until a just-spawned mitmdump's control API answers ``/health``.

    ``start_mitm`` returns as soon as the process is launched, but the addon's
    control server binds a moment later. Without this wait the first control
    call (the drive's capture) races it and fails with a bare connection refused.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _probe_health(controller, 0.5) is not None:
            return
        time.sleep(0.2)
    raise RuntimeError(f"the mitmproxy control API did not come up within {timeout:g}s")


def _stale_pattern() -> str:
    return f"mitmdump.*{Path(ADDON).name}"


def _pgrep_stale() -> list[int]:
    """Candidate PIDs whose full command line matches the addon pattern.

    Candidates ONLY, never a verdict: the pattern also catches innocent
    processes that merely mention mitmdump and the addon path (a developer's
    `grep mitmdump dokimos/net/addon_script.py`), so every candidate is
    verified by _is_our_mitmdump before any signal is sent."""
    listed = subprocess.run(
        ["pgrep", "-f", _stale_pattern()], capture_output=True, text=True, check=False
    )
    return [int(tok) for tok in listed.stdout.split() if tok.isdigit()]


def _ps(pid: int, field: str) -> str:
    """One `ps -p <pid> -o <field>` value ("comm=" = executable, "command=" =
    full command line), empty when the pid is gone."""
    return subprocess.run(
        ["ps", "-p", str(pid), "-o", field], capture_output=True, text=True, check=False
    ).stdout.strip()


def _is_our_mitmdump(pid: int) -> bool:
    """Require a mitmdump command whose addon resolves to Dokimos’s script."""
    comm = Path(_ps(pid, "comm=")).name
    argv = _ps(pid, "command=").split()
    if comm == "mitmdump":
        runs_mitmdump = True
    elif comm.startswith("python") and len(argv) > 1:
        runs_mitmdump = Path(argv[1]).name == "mitmdump"
    else:
        runs_mitmdump = False
    addon_name = Path(ADDON).name
    return runs_mitmdump and any(Path(tok).name == addon_name for tok in argv)


def _addon_script_argv(argv: list[str]) -> str | None:
    """The addon path passed to ``mitmdump -s`` / ``--scripts``, or None."""
    for i, tok in enumerate(argv):
        if tok in ("-s", "--scripts") and i + 1 < len(argv):
            return argv[i + 1]
    return None


def _launch_context_alive(pid: int) -> bool:
    """True when an adopted instance's addon script still exists on disk.

    An instance left behind by a deleted checkout (a retired worktree) still
    answers ``/health`` with a matching identity and serves its old flows — yet
    was observed to stop recording new ones, because the addon file it runs no
    longer exists. Treat a *missing absolute* addon path as stale; a bare or
    relative name (resolved by the OS) is left alone, so an ordinary spawn is
    never misread as an orphan.
    """
    script = _addon_script_argv(_ps(pid, "command=").split())
    if script is None:
        return False
    path = Path(script)
    return not (path.is_absolute() and not path.exists())


def _stale_targets() -> list[int]:
    return [pid for pid in _pgrep_stale() if _is_our_mitmdump(pid)]


def _adopted_pid() -> int | None:
    """Live pid of the instance we just adopted, or None when unattributable.

    Resolved with the same verified-pid machinery the stale-kill path uses
    (_pgrep_stale candidates filtered through _is_our_mitmdump), so an
    innocent bystander that merely mentions the addon can never be recorded
    as the proxy's pid."""
    targets = _stale_targets()
    return targets[0] if targets else None


@dataclass(frozen=True)
class AdoptedMitm:
    """Handle to an adopted mitmdump: not our child, so there is no Popen and
    no lifetime to own — only the live pid (resolved via _adopted_pid). pid is
    None when the instance is alive but unattributable; consumers record that
    as-is, never a guess. Duck-types the `.pid` surface Popen exposes."""

    pid: int | None


def _signal(pid: int, sig: int) -> None:
    # ProcessLookupError = already gone, the outcome we wanted.
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, sig)


def _kill_stale() -> int:
    """TERM the mitmdump instances running our addon, then escalate survivors
    to KILL after the grace window. Only verified pids are signalled (see
    _is_our_mitmdump). Returns 0 when every target died under TERM or there
    were no targets, 1 when KILL escalation was needed."""
    for pid in _stale_targets():
        _signal(pid, signal.SIGTERM)
    deadline = time.monotonic() + _KILL_GRACE_SECONDS
    while time.monotonic() < deadline:
        if not _stale_targets():
            return 0
        time.sleep(0.2)
    for pid in _stale_targets():
        _signal(pid, signal.SIGKILL)
    return 1


def stop_mitm() -> list[int]:
    """Stop every running Dokimos mitmdump; return the pids that were targeted.

    Exposed as ``dokimos mitm stop`` so a proxy left alive by a retired
    worktree can be shut down without hunting for its pid.
    """
    pids = _stale_targets()
    if pids:
        _kill_stale()
    return pids


def _wait_port_free(port: int, timeout: float = _KILL_GRACE_SECONDS) -> bool:
    """Block until 127.0.0.1:port refuses connections (old instance is gone)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return True
        time.sleep(0.2)
    return False


def ensure_mitm(
    log_path: Path,
    listen_port: int,
    control_port: int,
    confdir: Path,
    *,
    probe_timeout: float = 2.0,
    upstream: str | None = None,
) -> tuple[subprocess.Popen | AdoptedMitm, Literal["adopted", "respawned-stale", "spawned"]]:
    """Adopt a healthy Dokimos proxy or start a replacement.

    A pending ``upstream`` (Burp) cannot be verified on an already-running
    instance, so a fresh spawn is forced when one is requested — the mode must
    apply, and adopting a non-chained instance would silently drop the upstream.
    """
    controller = _controller_for(control_port)
    health = _probe_health(controller, probe_timeout)
    if upstream is None and health is not None and health.get("status") == "ok":
        identity = health.get("identity")
        # A proxy with a dead flow store needs restarting even if its identity matches.
        if identity == local_identity() and _probe_flows(controller, probe_timeout) is not None:
            pid = _adopted_pid()
            # Matching content + a live flow endpoint is not enough: an orphan
            # from a deleted checkout answers both yet records nothing new (its
            # addon file is gone). Only adopt a live launch context; leave the
            # unattributable case as it was — nothing to inspect, nothing gained.
            if pid is None or _launch_context_alive(pid):
                return AdoptedMitm(pid), "adopted"
        elif identity is None and not _mitmdump_available():
            # Unknown lineage but nothing to replace it with — killing the only
            # proxy would leave the run with no mitm at all.
            return AdoptedMitm(_adopted_pid()), "adopted"
        _kill_stale()
        _wait_port_free(control_port)
        ensure_confdir(confdir)
        proc = start_mitm(log_path, listen_port, control_port, confdir)
        _wait_control_ready(controller)
        return proc, "respawned-stale"
    if upstream is not None and health is not None:
        # Replace any running instance (which may or may not be chained).
        _kill_stale()
        _wait_port_free(control_port)
    ensure_confdir(confdir)
    mode: Literal["spawned"] = "spawned"
    proc = start_mitm(log_path, listen_port, control_port, confdir, upstream)
    _wait_control_ready(controller)
    return proc, mode
