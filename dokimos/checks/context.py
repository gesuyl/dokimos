"""CheckContext: handles and paths a check may consume. Nullability encodes
availability; `capabilities` is the authoritative filter the runner matches
`requires` against. Capability constants live HERE (registry re-exports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dokimos.evidence.store import RunDir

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
    provenance: Any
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
