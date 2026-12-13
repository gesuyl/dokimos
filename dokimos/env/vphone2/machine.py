"""Machine model and library paths for vphone 2.x.

2.x keeps machines in ``~/.vphone/machines/<name>/`` (the 1.x ``VMs/`` layout is
gone). Each machine folder carries ``config.plist`` (``schemaVersion=2``),
``launchpad.json`` (its Core Bundle), and a ``vphone.sock`` while it runs.
This module is the only place that knows those paths.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEFAULT_LIBRARY = Path.home() / ".vphone" / "machines"


def machines_root(root: Path | None = None) -> Path:
    """The machine library root: an explicit path, else ``~/.vphone/machines``.

    Dokimos resolves the root once, in the CLI, as
    ``cfg.library_root or bundle.library_root(cfg.vphone_root)`` — with
    ``cfg.vphone_root`` folding in ``$VPHONE_ROOT``. ``$VPHONE_LIBRARY_ROOT`` is
    no longer honored; this helper only fills in the default for a caller that
    passes no root.
    """
    return root if root is not None else DEFAULT_LIBRARY


def machine_dir(root: Path | None, name: str) -> Path:
    return machines_root(root) / name


def socket_path(root: Path | None, name: str) -> Path:
    return machine_dir(root, name) / "vphone.sock"


@dataclass(frozen=True)
class Machine:
    """One machine as ``vphone-cli vm list --json`` reports it."""

    name: str
    state: str
    ios: str | None = None
    cloud_os: str | None = None
    udid: str | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    network: str | None = None
    bundle: str | None = None
    guest_environment_bundle: str | None = None
    boot_chain_bundle: str | None = None
    control_socket: Path | None = None
    log: Path | None = None
    panicked: bool = False
    library_root: Path | None = None

    @property
    def running(self) -> bool:
        return self.state == "running"

    @property
    def busy(self) -> bool:
        return self.state.startswith("busy")


def parse_machine(data: dict[str, object]) -> Machine:
    """Build a :class:`Machine` from one ``vm list`` object, tolerating missing keys."""
    return Machine(
        name=str(data.get("name", "")),
        state=str(data.get("state", "unknown")),
        ios=_opt_str(data.get("ios")),
        cloud_os=_opt_str(data.get("cloudOS")),
        udid=_opt_str(data.get("udid")),
        cpu_count=_opt_int(data.get("cpuCount")),
        memory_mb=_opt_int(data.get("memoryMB")),
        network=_opt_str(data.get("network")),
        bundle=_opt_str(data.get("bundle")),
        guest_environment_bundle=_opt_str(data.get("guestEnvironmentBundle")),
        boot_chain_bundle=_opt_str(data.get("bootChainBundle")),
        control_socket=_opt_path(data.get("controlSocket")),
        log=_opt_path(data.get("log")),
        panicked=bool(data.get("panicked", False)),
        library_root=_opt_path(data.get("libraryRoot")),
    )


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def _opt_int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, str)):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _opt_path(value: object) -> Path | None:
    if value is None:
        return None
    text = str(value)
    return Path(text) if text else None
