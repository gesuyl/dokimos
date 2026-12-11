"""Proxy trust evidence: the canary host and the TrustOutcome record.

The 1.x SSH CA-trust plumbing that used to live beside these is gone; only the
evidence shape survives, and the vphone 2.x producer
(:mod:`dokimos.env.vphone2.net`) fills it.
"""

from __future__ import annotations

from dataclasses import dataclass

#: A host the proxy answers itself, so a request to it proves interception.
CANARY_HOST = "canary.dokimos.test"

_PROFILE_LABELS = (
    ("profile", "profile installed"),
    ("trust_toggle", "trust toggle"),
    ("ca_identity", "installed-CA identity"),
)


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


def summarize_system_profile(
    profile_state: dict[str, str] | None,
    ca_fingerprint: str | None,
    gui_probe: str | None,
) -> str:
    """One derived line from profile_state + the CA comparison.

    Keeps old trust.json readers working (a single ``system_profile`` string)
    while the structured fields carry the detail.
    """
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
        f"VM HTTPS observation: {gui_probe}"
        if gui_probe is not None
        else "VM HTTPS observation: not run"
    )
    return "; ".join(parts)
