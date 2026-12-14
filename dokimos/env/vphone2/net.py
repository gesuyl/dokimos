"""2.x guest proxy + CA trust setup (over the vphoned RPC API, no SSH).

The 1.x path configured the guest proxy by scp-ing ``preferences.plist`` and
``killall configd``, then trusted the CA by appending it to the Procursus
OpenSSL bundle. 2.x replaces scp with ``files.plist`` / ``files.write``, the
kill with ``processes.kill``, and the OpenSSL bundle with the **system** trust
store via ``security.ca_install`` -- so an app's ``URLSession`` traverses the
proxy, which is what the traffic checks need.
"""

from __future__ import annotations

import base64
import contextlib
import plistlib
from pathlib import Path
from typing import Any

from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.session import VphoneSession
from dokimos.net.ca import ca_fingerprint, ensure_confdir
from dokimos.net.control import MitmController
from dokimos.net.trust import TrustOutcome, summarize_system_profile

GUEST_PREFS = "/var/preferences/SystemConfiguration/preferences.plist"


class NetworkSetupError(Exception):
    def __init__(self, message: str, *, diagnosis: str) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


def _proxy_target(host: str, port: int) -> dict[str, int | str]:
    return {
        "HTTPEnable": 1,
        "HTTPProxy": host,
        "HTTPPort": port,
        "HTTPSEnable": 1,
        "HTTPSProxy": host,
        "HTTPSPort": port,
        "ProxyAutoConfigEnable": 0,
    }


def configure_guest_proxy(
    session: VphoneSession, proxy_host: str, proxy_port: int, *, settle: float = 4.0
) -> bool:
    """Point every network service's HTTP/HTTPS proxy at the host. Returns changed.

    Waits ``settle`` seconds after restarting configd so it republishes the
    proxy before an app is launched: a fresh machine that is driven immediately
    lets the app's first request race the republish, so it resolves the host
    locally and never reaches the proxy (seen as an empty drive capture).
    """
    try:
        prefs = session.call("files.plist", {"path": GUEST_PREFS}).get("plist")
    except Vphone2Error as exc:
        raise NetworkSetupError(
            f"could not read {GUEST_PREFS}",
            diagnosis=f"files.plist refused: {exc}",
        ) from exc
    if not isinstance(prefs, dict):
        raise NetworkSetupError(
            f"{GUEST_PREFS} is not a plist object",
            diagnosis="the guest's SystemConfiguration preferences were unreadable",
        )
    target = _proxy_target(proxy_host, proxy_port)
    changed = False
    for service in (prefs.get("NetworkServices") or {}).values():
        if isinstance(service, dict) and service.get("Proxies") != target:
            service["Proxies"] = target
            changed = True
    if not changed:
        return False
    payload = base64.b64encode(plistlib.dumps(prefs)).decode()
    session.call("files.write", {"path": GUEST_PREFS, "content": payload, "encoding": "base64"})
    _restart_configd(session)
    # A plist write + configd restart do NOT re-apply the proxy to the active
    # service promptly (the app then resolves hosts locally and never reaches the
    # proxy). Cycling the NIC forces configd to re-apply it; verified this is the
    # step that makes the first run's capture non-empty.
    session.replug_network(settle=settle)
    return True


def _restart_configd(session: VphoneSession) -> None:
    """SIGTERM configd so it republishes the proxy settings; launchd restarts it."""
    with contextlib.suppress(Vphone2Error):
        listing = session.call("processes.list", {"filter": "configd", "limit": 20})
        for process in listing.get("processes", []):
            pid = process.get("pid")
            if isinstance(pid, int):
                with contextlib.suppress(Vphone2Error):
                    session.call("processes.kill", {"pid": pid, "signal": "TERM", "force": True})


def install_ca(session: VphoneSession, ca_pem: str) -> dict[str, Any]:
    """Install the mitm CA as a trusted root (system trust store)."""
    return session.call("security.ca_install", {"pem": ca_pem, "force": True})


def capture_traffic(
    session: VphoneSession,
    *,
    seconds: float = 20.0,
    interface: str = "en0",
    filter: str | None = None,
) -> dict[str, Any]:
    """Capture packets guest-side for ``seconds``; return the pcap summary.

    Blocking — ``network.capture`` runs for the whole window — so run it in a
    thread alongside the drive. Protocol-agnostic (UDP, QUIC, custom TCP that the
    HTTP proxy never sees) and needs no CA: the packet-level evidence beside the
    proxy flows.
    """
    params: dict[str, Any] = {
        "seconds": min(max(seconds, 1.0), 60.0),  # the verb caps the window at 60
        "interface": interface,
    }
    if filter:
        params["filter"] = filter
    return session.call("network.capture", params)


def prepare_guest_network(
    session: VphoneSession,
    controller: MitmController,
    *,
    proxy_host: str,
    proxy_port: int,
    confdir: Path,
) -> TrustOutcome:
    """Configure the proxy + trust; return a 1.x-shaped :class:`TrustOutcome`.

    No synthetic canary here: on 2.x there is no guest ``curl``. The evidence is
    the app's own request surfacing in the drive capture, so the caller verifies
    the proxy from ``drive_flows`` instead (the run's cert-pinning check).
    """
    errors: dict[str, str] = {}
    try:
        ensure_confdir(confdir)
    except Exception as exc:  # noqa: BLE001 - recorded, never raised
        errors["confdir"] = _reason(exc)
    ca_pem_path = confdir / "mitmproxy-ca-cert.pem"
    fingerprint: str | None = None
    with contextlib.suppress(Exception):
        fingerprint = ca_fingerprint(ca_pem_path)
    try:
        configure_guest_proxy(session, proxy_host, proxy_port)
    except Exception as exc:  # noqa: BLE001
        errors["proxy"] = _reason(exc)
    installed_sha: str | None = None
    try:
        ca_text = ca_pem_path.read_text()
        reply = install_ca(session, ca_text)
        installed_sha = str(reply.get("sha256") or "") or None
    except Exception as exc:  # noqa: BLE001
        errors["trust"] = _reason(exc)
    # vphone returns the *installed* anchor's sha256 (bare hex, matching
    # `ca_fingerprint`). Confirm it is the CA we serve, so `trust.json` is
    # evidence — not merely "the call raised nothing".
    served = (fingerprint or "").removeprefix("sha256:").lower()
    verified = bool(served) and served == (installed_sha or "").lower()
    return TrustOutcome(
        cli_trust="trust" not in errors,
        cli_verified=verified,
        system_profile=summarize_system_profile(None, fingerprint, None),
        canary=False,
        ca_fingerprint=fingerprint,
        profile_state=None,
        gui_probe=None,
        errors=errors or None,
    )


def _reason(exc: Exception) -> str:
    detail = getattr(exc, "diagnosis", None)
    return f"{type(exc).__name__}: {exc} — {detail}" if detail else f"{type(exc).__name__}: {exc}"
