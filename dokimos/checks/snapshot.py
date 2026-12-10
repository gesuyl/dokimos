"""Flag a background (app-switcher) snapshot left by the app."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_GUEST, CheckContext
from dokimos.checks.registry import Check
from dokimos.env.vphone2.snapshot import SnapshotError, list_files
from dokimos.report.model import Finding

_NAME = "background-snapshot"
_EVIDENCE = "evidence/snapshot/snapshots.json"


def _run(ctx: CheckContext) -> list[Finding]:
    session = ctx.guest
    if session is None or not ctx.container_path:
        return []
    root = f"{ctx.container_path.rstrip('/')}/Library/SplashBoard/Snapshots"
    try:
        files = list_files(session, root)
    except SnapshotError:
        # The directory is absent until the app is first suspended — the common
        # "no snapshot" case degrades to no finding, it is not an error.
        files = []
    snapshots = [path for path, _ in files if path.endswith(".ktx")]
    ctx.run.artifact("snapshot/snapshots.json").write_text(
        json.dumps({"root": root, "snapshots": snapshots}, indent=2)
    )
    if not snapshots:
        return []
    return [
        Finding(
            id="snapshot-1",
            check=_NAME,
            title=f"App leaves a background snapshot for the app switcher ({len(snapshots)})",
            masvs_refs=("MASVS-STORAGE-1",),
            severity="info",
            status="needs-manual-review",
            evidence=(Path(_EVIDENCE),),
            notes=(
                f"{len(snapshots)} SplashBoard snapshot(s) exist under the container. If the "
                "captured screen shows credentials or personal data, it is visible in the app "
                "switcher and via the snapshot store; the app did not opt out. Review the .ktx "
                "files (decoded) against the sensitive screens."
            )
            + (f" {ctx.drive_note}" if ctx.drive_note else ""),
            preview=", ".join(Path(p).name for p in snapshots[:2]),
            mastg_refs=("MASTG-TEST-0290",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Detect an app-switcher (background) snapshot in the container",
    masvs_refs=("MASVS-STORAGE-1",),
    requires=frozenset({CAP_APP, CAP_GUEST}),
    run=_run,
    mastg_refs=("MASTG-TEST-0290",),
)
