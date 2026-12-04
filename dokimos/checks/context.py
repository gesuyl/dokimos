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
CAP_APP = "app"
CAP_SSH = "ssh"
CAP_FRIDA = "frida"
CAP_MITM = "mitm"
CAP_SOURCE = "source"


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
    container_path: str | None = None
    snapshots: dict[str, Path | None] = field(default_factory=dict)
    drive_flows: list[dict] | None = None
    capabilities: frozenset[str] = frozenset({CAP_IPA})
    source_root: Path | None = None
    sast_exclude: tuple[str, ...] = ()
    bundle_components: tuple[BundleComponent, ...] = ()

    @cached_property
    def drive_requests(self) -> list[dict]:
        return unique_flows(self.drive_flows or [])

    @cached_property
    def binary_data(self) -> bytes:
        return self.binary_path.read_bytes()

    @cached_property
    def binary_strings(self) -> tuple[tuple[int, str], ...]:
        return tuple(extract_strings(self.binary_data))
