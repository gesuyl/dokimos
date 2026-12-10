"""Golden-image contract: verify the baked supervisor is present and current.

.. deprecated:: 2026-12-09 (vphone 2.x repivot)
    This is the **1.x** golden contract (a `re.dokimos.guestd` `.deb` baked into
    the image). vphone 2.x replaces it with `vm create` templates plus
    `bootstrap.install`; the check stays only until the 2.x lifecycle is wired.
    See `docs/foundations/repivot-vphone-2x.md`. The constants below were the
    retired `dokimos.guest` protocol's and are kept for the check's comparison.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol

# Were the retired `dokimos.guest` supervisor protocol's (archive/dokimos-guest-1x).
PROTOCOL_VERSION = 1
SUPERVISOR_PORT = 29100

MANIFEST_REMOTE = "/var/jb/var/dokimos/golden-manifest.json"
PACKAGE = "re.dokimos.guestd"


class Shell(Protocol):
    def run(self, cmd: str, timeout: float | None = None) -> tuple[int, str, str]: ...


@dataclass(frozen=True)
class GoldenReport:
    """The golden contract's verdict. ``problems`` is empty when ok."""

    installed: bool
    version: str | None
    protocol: int | None
    listening: bool
    problems: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.problems


class GoldenError(Exception):
    def __init__(self, message: str, *, diagnosis: str = "") -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


def verify_golden(
    ssh: Shell,
    *,
    port: int = SUPERVISOR_PORT,
    expected_protocol: int = PROTOCOL_VERSION,
) -> GoldenReport:
    """Check the golden's baked supervisor against the host's expectations."""
    problems: list[str] = []

    rc, dpkg_out, _ = ssh.run(f"dpkg -s {PACKAGE}")
    installed = rc == 0 and "Status: install ok installed" in dpkg_out
    version = next(
        (
            line.split(":", 1)[1].strip()
            for line in dpkg_out.splitlines()
            if line.startswith("Version:")
        ),
        None,
    )
    if not installed:
        problems.append(
            f"{PACKAGE} is not installed — build it (guest/build.sh) and rebuild the golden"
        )

    _, manifest_text, _ = ssh.run(f"cat {MANIFEST_REMOTE} 2>/dev/null || true")
    protocol: int | None = None
    if manifest_text.strip():
        try:
            protocol = json.loads(manifest_text).get("protocol")
        except json.JSONDecodeError:
            problems.append(f"{MANIFEST_REMOTE} is not valid JSON")
    else:
        problems.append(f"{MANIFEST_REMOTE} is missing (bake the supervisor .deb)")
    if protocol != expected_protocol:
        problems.append(f"protocol mismatch: golden={protocol} host={expected_protocol}")

    _, net, _ = ssh.run(f"netstat -an | grep {port} | grep LISTEN || true")
    listening = "LISTEN" in net
    if not listening:
        problems.append(f"supervisor is not listening on :{port}")

    return GoldenReport(installed, version, protocol, listening, tuple(problems))
