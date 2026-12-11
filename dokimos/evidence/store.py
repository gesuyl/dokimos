"""Per-run artifact store. Everything here is gitignored by policy (AGENTS.md)."""

from __future__ import annotations

import datetime as dt
import fcntl
import json
import re
import subprocess
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path

import dokimos

_DEFAULT_LIMITATIONS = [
    "Push notifications, cellular, and NFC are absent in the vphone VM.",
    "Secure Enclave / App Attest / DeviceCheck assessment is out of scope; "
    "the app may run with mocked attestation responses.",
]

_SLUG = re.compile(r"[^a-z0-9-]+")
_RUN_STAMP = re.compile(r"-(\d{8}-\d{6})(?:-(\d+))?$")


@dataclass
class EnvironmentManifest:
    created: str
    dokimos_version: str
    vphone_cli_version: str | None = None
    vphone_cli_pin: str | None = None
    vm_name: str | None = None
    vm_udid: str | None = None
    ios_version: str | None = None
    ios_build: str | None = None
    variant: str | None = None
    guest_ip: str | None = None
    install_route: str | None = None
    provenance_kind: str | None = None
    unsigned_allowed: bool = False
    mitmproxy_version: str | None = None
    mitm_mode: str | None = None
    mitm_pid: int | None = None
    traffic_verified: bool = False
    # Guest transport mode actually used: "direct" or "relay" (Apple ssh loopback).
    transport: str | None = None
    # Guest-state source actually used: "poll", "stream", or a fallback note.
    guest_state: str | None = None
    drive_status: str | None = None
    known_limitations: list[str] = field(default_factory=lambda: list(_DEFAULT_LIMITATIONS))
    bundle_id: str | None = None  # attach's run-dir card reads it from here
    source_commit: str | None = None  # git HEAD of the --source checkout, when given
    dokimos_commit: str | None = None  # git HEAD of the dokimos checkout producing the run

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @staticmethod
    def from_json(text: str) -> EnvironmentManifest:
        return EnvironmentManifest(**json.loads(text))


@dataclass(frozen=True)
class RunDir:
    root: Path

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def evidence(self) -> Path:
        return self.root / "evidence"

    @property
    def manifest_path(self) -> Path:
        return self.root / "manifest.json"

    @property
    def meta_path(self) -> Path:
        return self.root / "meta.json"

    def write_manifest(self, manifest: EnvironmentManifest) -> None:
        self.manifest_path.write_text(manifest.to_json())

    def write_meta(self, data: dict) -> None:
        self.meta_path.write_text(json.dumps(data, indent=2))

    def artifact(self, rel_path: str) -> Path:
        target = self.evidence / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        return target


def worktree_root() -> Path | None:
    """Git worktree root of CWD, or None outside a repo / git unavailable."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return Path(res.stdout.strip())


def runs_root() -> Path:
    root = worktree_root()
    return root / "runs" if root is not None else Path("runs")


def _creation_key(run_dir: Path) -> tuple[str, int, str]:
    match = _RUN_STAMP.search(run_dir.name)
    if match is None:
        return "", 0, run_dir.name
    return match[1], int(match[2] or 1), run_dir.name


class RunStoreBusy(RuntimeError):
    """The store is in use by another process."""


class RunStore:
    """Store assessment evidence under the checkout’s runs directory."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self._base = base_dir if base_dir is not None else runs_root()

    def activity(self) -> AbstractContextManager[None]:
        return self._lock(fcntl.LOCK_SH)

    def pruning(self) -> AbstractContextManager[None]:
        return self._lock(fcntl.LOCK_EX | fcntl.LOCK_NB)

    @contextmanager
    def _lock(self, operation: int) -> Iterator[None]:
        self._base.mkdir(parents=True, exist_ok=True)
        with (self._base / ".activity.lock").open("a") as lock:
            try:
                fcntl.flock(lock, operation)
            except BlockingIOError as exc:
                raise RunStoreBusy(
                    "Run storage is busy. Retry cleanup after active work finishes."
                ) from exc
            yield

    def directories(self, *, by_creation: bool = False) -> list[Path]:
        runs = [path for path in self._base.glob("assess-*") if path.is_dir()]
        if by_creation:
            runs.sort(key=_creation_key, reverse=True)
        return runs

    def latest_for_vm(self, vm_name: str) -> Path | None:
        for path in self.directories(by_creation=True):
            try:
                meta = json.loads(RunDir(path).meta_path.read_text())
            except (OSError, ValueError):
                continue
            if isinstance(meta, dict) and meta.get("vm_name") == vm_name:
                return path
        return None

    def create(self, app_label: str) -> RunDir:
        slug = _SLUG.sub("-", app_label.lower()).strip("-") or "app"
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        # Claim a unique run directory even when two runs start in the same second.
        suffix = ""
        while True:
            root = self._base / f"assess-{slug}-{stamp}{suffix}"
            try:
                root.mkdir(parents=True, exist_ok=False)
                break
            except FileExistsError:
                suffix = f"-{int(suffix[1:]) + 1 if suffix else 2}"
        (root / "logs").mkdir(exist_ok=True)
        (root / "evidence").mkdir(exist_ok=True)
        return RunDir(root)


def _repo_commit() -> str | None:
    """Short HEAD of the dokimos checkout, or None outside a repo / on any
    failure — provenance stamping must never abort a run."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=Path(__file__).resolve().parent.parent,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout.strip() if res.returncode == 0 else None


def fresh_manifest() -> EnvironmentManifest:
    return EnvironmentManifest(
        created=dt.datetime.now().isoformat(timespec="seconds"),
        dokimos_version=dokimos.__version__,
        dokimos_commit=_repo_commit(),
    )
