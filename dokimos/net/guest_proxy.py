"""Configure the iOS guest proxy and verify traffic and CA trust."""

from __future__ import annotations

import plistlib
import sqlite3
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from dokimos.net.ca import ca_fingerprint, ensure_confdir
from dokimos.net.control import MitmController

GUEST_PREFS = "/var/preferences/SystemConfiguration/preferences.plist"
CANARY_HOST = "canary.dokimos.test"

# Procursus curl uses its OpenSSL trust bundle, separate from iOS system trust.
GUEST_SSL_BUNDLE = "/var/jb/etc/ssl/cert.pem"
_BUNDLE_MARKER = "# dokimos mitm CA"
_TRUST_VERIFY_HOST = "example.com"
_KEYCHAIN_DB = "/var/Keychains/keychain-2.db"


def inject_proxy(plist_bytes: bytes, host: str, port: int) -> bytes:
    data = plistlib.loads(plist_bytes)
    changed = False
    for service in (data.get("NetworkServices") or {}).values():
        # Apply the proxy to every service because Router can be absent until DHCP completes.
        proxies = service.get("Proxies") or {}
        target = {
            "HTTPEnable": 1,
            "HTTPProxy": host,
            "HTTPPort": port,
            "HTTPSEnable": 1,
            "HTTPSProxy": host,
            "HTTPSPort": port,
            "ProxyAutoConfigEnable": 0,
        }
        if proxies != target:
            service["Proxies"] = target
            changed = True
    return plistlib.dumps(data) if changed else plist_bytes


def configure_guest_proxy(ssh: Any, proxy_host: str, proxy_port: int) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="dokimos-proxy-") as tmp:
        local = Path(tmp) / "preferences.plist"
        ssh.get_file(GUEST_PREFS, local)
        local.write_bytes(inject_proxy(local.read_bytes(), proxy_host, proxy_port))
        ssh.put_file(local, GUEST_PREFS)
    # Restart configd so it republishes proxy settings; a hangup leaves stale settings.
    rc, _, err = ssh.run("killall configd", timeout=15)
    if rc != 0:
        raise RuntimeError(f"configd restart failed: {err.strip()[:200]}")


def verify_traffic_canary(
    ssh: Any,
    controller: MitmController,
    *,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 30.0,
) -> bool:
    rc, _, _ = ssh.run(
        f"curl -x http://{proxy_host}:{proxy_port} -sS -m 10"
        f" http://{CANARY_HOST}/ping >/dev/null 2>&1",
        timeout=20,
    )
    if rc != 0:
        # curl absent or no route: still poll — some failures still produce flows
        pass
    return controller.wait_for_host(CANARY_HOST, timeout=timeout)


@dataclass(frozen=True)
class TrustOutcome:
    """Record network, trust, and profile checks and any errors."""

    cli_trust: bool
    cli_verified: bool
    system_profile: str
    canary: bool = False
    ca_fingerprint: str | None = None
    profile_state: dict[str, str] | None = None
    gui_probe: str | None = None
    errors: dict[str, str] | None = None


_PROFILE_LABELS = (
    ("profile", "profile installed"),
    ("trust_toggle", "trust toggle"),
    ("ca_identity", "installed-CA identity"),
)


def _summarize_system_profile(
    profile_state: dict[str, str] | None,
    ca_fingerprint: str | None,
    gui_probe: str | None,
) -> str:
    """One DERIVED line from profile_state + the CA comparison — replaces the
    old hardcoded "skipped" claim so old trust.json readers keep working while
    the structured fields carry the detail."""
    if profile_state is None:
        parts = ["profile state unread: read_profile_state has not run"]
    else:
        parts = []
        for key, label in _PROFILE_LABELS:
            value = profile_state.get(key)
            if value is None:
                continue
            if value.startswith("unread:"):
                parts.append(f"{label} {value}")
            else:
                parts.append(f"{label}: {value}")
    parts.append(
        f"served CA {ca_fingerprint}" if ca_fingerprint else "served CA fingerprint unread"
    )
    parts.append(
        f"GUI trust probe: {gui_probe}"
        if gui_probe is not None
        else "GUI trust probe: not run — the behavioral oracle carries the CA-match verdict"
    )
    return "; ".join(parts)


def fill_gui_probe(outcome: TrustOutcome, verdict: str) -> TrustOutcome:
    """Set the behavioral oracle's verdict, re-deriving `system_profile` so
    the one-line summary never contradicts the structured field it folds in.
    The DRIVE consumer (the pipeline run's post-drive section) owns the
    pass/fail decision — it reads the drive flow window; the install path
    (no drive) never calls this, so its outcomes keep gui_probe None."""
    return replace(
        outcome,
        gui_probe=verdict,
        system_profile=_summarize_system_profile(
            outcome.profile_state, outcome.ca_fingerprint, verdict
        ),
    )


def _reason(exc: Exception) -> str:
    """Failure reasons carry the cause's own diagnosis when it has one —
    dokimos env errors raise with a `diagnosis` that says what to do."""
    detail = getattr(exc, "diagnosis", None)
    return f"{type(exc).__name__}: {exc} — {detail}" if detail else f"{type(exc).__name__}: {exc}"


def _append_ca_to_bundle(ssh: Any, ca_pem: Path) -> bool:
    """Stream the CA into the guest's OpenSSL bundle (idempotent by marker)."""
    rc, out, _ = ssh.run(f"grep -c '{_BUNDLE_MARKER}' {GUEST_SSL_BUNDLE}", timeout=15)
    if rc == 0 and out.strip().isdigit() and int(out.strip()) > 0:
        return True  # already appended — never grow the bundle per run
    ssh.put_file(ca_pem, "/tmp/dokimos-mitm-ca.pem")
    rc, _, err = ssh.run(
        f"echo '{_BUNDLE_MARKER}' >> {GUEST_SSL_BUNDLE}"
        f" && cat /tmp/dokimos-mitm-ca.pem >> {GUEST_SSL_BUNDLE}",
        timeout=15,
    )
    if rc != 0:
        raise RuntimeError(f"CA append to {GUEST_SSL_BUNDLE} failed: {err.strip()[:200]}")
    return True


def configure_guest_trust(
    ssh: Any,
    controller: MitmController,
    *,
    ca_pem: Path,
    proxy_host: str,
    proxy_port: int,
) -> TrustOutcome:
    """Install the proxy CA for guest CLI tools and verify a proxied TLS request."""
    cli_trust = _append_ca_to_bundle(ssh, ca_pem)
    rc, out, _ = ssh.run(
        f"curl -x http://{proxy_host}:{proxy_port} -sS -m 15 -o /dev/null"
        f" -w '%{{http_code}}' https://{_TRUST_VERIFY_HOST} 2>/dev/null",
        timeout=30,
    )
    code = out.strip()
    cli_verified = cli_trust and rc == 0 and code == "200"
    if cli_verified:
        flows = controller.flows(host=_TRUST_VERIFY_HOST)
        cli_verified = any(
            f.get("scheme") == "https" and f.get("host") == _TRUST_VERIFY_HOST for f in flows
        )
    try:
        fingerprint: str | None = ca_fingerprint(ca_pem)
    except Exception:  # noqa: BLE001 — best-effort record; the caller reports the miss
        fingerprint = None
    return TrustOutcome(
        cli_trust=cli_trust,
        cli_verified=cli_verified,
        ca_fingerprint=fingerprint,
        system_profile=_summarize_system_profile(None, fingerprint, None),
    )


def read_profile_state(ssh: Any) -> dict[str, str]:
    """Read iOS trust profile state from the guest keychain."""
    state: dict[str, str] = {}
    try:
        state["profile"] = _keychain_cert_row_present(ssh)
    except Exception as exc:  # noqa: BLE001 — unread is a result, never a raise
        state["profile"] = f"unread: keychain cert-row query failed ({_reason(exc)})"
    state["trust_toggle"] = (
        "unread: no static toggle read on this build — no tctl table in "
        "keychain-2.db, no trust bit in any swept plist"
    )
    state["ca_identity"] = (
        "unread: keychain cert rows are encrypted (cenc=3) — the installed "
        "DER is not statically extractable; the gui_probe behavioral oracle "
        "carries the CA-match verdict"
    )
    return state


def _keychain_cert_row_present(ssh: Any) -> str:
    with tempfile.TemporaryDirectory(prefix="dokimos-profile-") as tmp:
        db = Path(tmp) / "keychain-2.db"
        ssh.get_file(_KEYCHAIN_DB, db, timeout=60)
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            # The doc's verbatim working query (host-side sqlite3):
            rows = con.execute(
                "SELECT rowid, ctyp, cenc, hex(persistref), hex(sha1) FROM cert"
            ).fetchall()
        finally:
            con.close()
    return "yes" if rows else "no"


def prepare_guest_network(
    ssh: Any,
    controller: MitmController,
    *,
    proxy_host: str,
    proxy_port: int,
    confdir: Path,
) -> TrustOutcome:
    """Configure the proxy and CA, run the traffic canary, and record available trust evidence."""
    errors: dict[str, str] = {}
    try:
        ensure_confdir(confdir)
    except Exception as exc:  # noqa: BLE001 — recorded, never raised
        errors["confdir"] = _reason(exc)
    cli_trust = False
    cli_verified = False
    fingerprint: str | None = None
    try:
        configure_guest_proxy(ssh, proxy_host, proxy_port)
    except Exception as exc:  # noqa: BLE001
        errors["proxy"] = _reason(exc)
    try:
        trust = configure_guest_trust(
            ssh,
            controller,
            ca_pem=confdir / "mitmproxy-ca-cert.pem",
            proxy_host=proxy_host,
            proxy_port=proxy_port,
        )
        cli_trust, cli_verified = trust.cli_trust, trust.cli_verified
        fingerprint = trust.ca_fingerprint
    except Exception as exc:  # noqa: BLE001
        errors["trust"] = _reason(exc)
    if fingerprint is None and "confdir" not in errors:
        # A null fingerprint is never silent — say which leg lost it.
        if "trust" in errors:
            errors["ca_fingerprint"] = (
                "unread: the trust step failed before the CA could be "
                f"fingerprinted ({errors['trust'][:150]})"
            )
        else:
            errors["ca_fingerprint"] = (
                "unread: mitmproxy-ca-cert.pem missing or malformed in the confdir"
            )
    canary = False
    try:
        canary = verify_traffic_canary(
            ssh, controller, proxy_host=proxy_host, proxy_port=proxy_port
        )
    except Exception as exc:  # noqa: BLE001
        errors["canary"] = _reason(exc)
    profile_state = read_profile_state(ssh)
    return TrustOutcome(
        cli_trust=cli_trust,
        cli_verified=cli_verified,
        system_profile=_summarize_system_profile(profile_state, fingerprint, None),
        canary=canary,
        ca_fingerprint=fingerprint,
        profile_state=profile_state,
        gui_probe=None,
        errors=errors or None,
    )
