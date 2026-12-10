"""CheckContext: handles and paths a check may consume. Nullability encodes
availability; `capabilities` is the authoritative filter the runner matches
`requires` against. Capability constants live HERE (registry re-exports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dokimos.evidence.store import RunDir
from dokimos.intake.provenance import Provenance
from dokimos.intake.strings import extract_strings
from dokimos.net.store import unique_flows

if TYPE_CHECKING:
    from dokimos.intake.extract import BundleComponent

CAP_IPA = "ipa"
# CAP_APP means "the app's process was verified running this run" — NOT "the UI
# drive completed". A drive abort after the verified launch still grants it, so
# app-dependent checks run against the pre-abort state instead of silently
# skipping. CAP_DRIVE records a completed UI drive.
CAP_APP = "app"
# CAP_STORAGE means "guest storage is readable for snapshots" (1.x: SSH; 2.x: the
# vphoned file API). CAP_KEYCHAIN means "keychain items are readable" (1.x:
# Frida; 2.x: keychain.*). Naming the *capability* keeps the check independent of
# which substrate supplies it.
CAP_STORAGE = "storage"
CAP_KEYCHAIN = "keychain"
# CAP_GUEST means "the vphone 2.x session is available" for checks that read the
# guest directly (system log, pasteboard, background snapshots).
CAP_GUEST = "guest"
# CAP_APP_LIVE means the app's process is confirmed running AT CHECK TIME. The
# drive-abort diagnostic can background (and get the app reaped), so after an
# abort the pipeline relaunches and re-probes; only then is this granted. A check
# that must attach to a live process (keychain) requires it, so an app that
# cannot be recovered SKIPS (a missing capability) rather than ERRORING.
CAP_APP_LIVE = "app-live"
CAP_DRIVE = "drive"
CAP_SSH = "ssh"
CAP_FRIDA = "frida"
CAP_MITM = "mitm"
CAP_SOURCE = "source"
# Set when the guest transport had to relay over an Apple ssh loopback tunnel
# (direct path blocked by macOS Local Network Privacy).
CAP_RELAY = "relay"

# Appended to app-dependent findings when the UI drive did not complete, so a
# pre-abort observation is never read as a full-drive observation.
DRIVE_ABORTED_NOTE = (
    "UI drive did not complete (see the run's drive_status); this observation covers the "
    "pre-abort window only."
)


@dataclass(frozen=True)
class CheckContext:
    run: RunDir
    ipa_path: Path
    binary_path: Path
    plist_path: Path
    bundle_id: str
    provenance: Provenance | None
    ssh: Any | None = None
    frida: Any | None = None
    mitm: Any | None = None
    sock: Any | None = None
    # The vphone 2.x session, when the run is on the 2.x substrate. Checks that
    # used Frida/SSH prefer this when present.
    guest: Any | None = None
    container_path: str | None = None
    snapshots: dict[str, Path | None] = field(default_factory=dict)
    drive_flows: list[dict] | None = None
    capabilities: frozenset[str] = frozenset({CAP_IPA})
    source_root: Path | None = None
    sast_exclude: tuple[str, ...] = ()
    bundle_components: tuple[BundleComponent, ...] = ()
    # Archive path of the primary bundle (e.g. "Payload/x.app"); the secrets
    # check scans its text-ish members. None for legacy contexts/tests.
    archive_app_path: str | None = None
    drive_completed: bool = False
    # Opt-in: deliver malformed deep links via apps.open_url. Off by default
    # because the guest's self-scheme confirmation modal cannot be dismissed
    # (see dokimos/checks/url_scheme.py).
    url_scheme_fuzz: bool = False

    @property
    def drive_note(self) -> str:
        """The drive-abort caveat, or "" when the UI drive completed."""
        return "" if self.drive_completed else DRIVE_ABORTED_NOTE

    @cached_property
    def drive_requests(self) -> list[dict]:
        return unique_flows(self.drive_flows or [])

    @cached_property
    def binary_data(self) -> bytes:
        return self.binary_path.read_bytes()

    @cached_property
    def binary_strings(self) -> tuple[tuple[int, str], ...]:
        return tuple(extract_strings(self.binary_data))
