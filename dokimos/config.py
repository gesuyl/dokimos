"""Load Dokimos configuration from TOML."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

CONFIG_FILENAME = "dokimos.toml"


@dataclass(frozen=True)
class SshConfig:
    user: str = "mobile"
    password: str = "alpine"
    port: int = 22222
    connect_timeout: float = 10.0


@dataclass(frozen=True)
class ProxyConfig:
    listen_port: int = 8080
    control_port: int = 8797
    # Dokimos-owned confdir.
    # None => mitm_confdir() resolves the default (~/.dokimos/mitm), never
    # the ambient ~/.mitmproxy.
    confdir: Path | None = None
    # Chain every proxied request to an upstream proxy (e.g. Burp:
    # "http://127.0.0.1:8080"). Dokimos keeps the guest-facing proxy + capture;
    # the upstream tool gets the traffic for interactive tamper/replay/scan.
    upstream: str | None = None


# Lives here (not in pipeline/drive.py) so DokimosConfig can carry a plan
# without config -> pipeline imports.
DRIVE_ACTIONS = (
    "tap-prominent",
    "tap",
    "tap-element",
    "type",
    "send-action",
    "call",
    "discover",
    "wait",
    "screenshot",
)

# Guest-state model: poll (request/response, the default) | stream (push, the
# Frida sensor stream) | auto (stream, fall back to poll on a wedge).
GUEST_STATE_MODES = ("poll", "stream", "auto")

# Guest-control substrate: 1x (the Frida/SSH sense layer, the default) | 2x (the
# vphone 2.x vphoned API in dokimos/env/vphone2). 2x needs a 2.x machine.
CONTROL_MODES = ("1x", "2x")


@dataclass(frozen=True)
class DriveStep:
    """One scripted drive action. `x`/`y` are FRACTIONAL (0.0-1.0) panel coords
    (resolved against the VM panel size) so a plan survives a different screen;
    `secs` is the poll deadline for `tap-prominent` and the sleep for `wait`;
    `selector` is the accessibility label a `tap-element` step taps the frame
    center of, the action selector a `send-action` step fires, or the method a
    `call` step invokes; `target` is the class name a `call` resolves its
    receiver from (`"app"` = the app delegate); `index` picks the nth match."""

    action: str
    x: float | None = None
    y: float | None = None
    secs: float = 1.0
    selector: str | None = None
    target: str | None = None
    index: int = 0
    # `type`: the text to enter into the element named by `selector`.
    text: str | None = None


def _drive_steps(drive_data: dict) -> tuple[DriveStep, ...]:
    steps = []
    for item in drive_data.get("steps", []):
        action = str(item.get("action", ""))
        if action not in DRIVE_ACTIONS:
            raise ValueError(
                f"drive.steps action {action!r} is not one of {DRIVE_ACTIONS} — "
                "a typo here would silently skip part of the drive"
            )
        selector = item.get("selector")
        if action in ("tap-element", "type", "send-action", "call") and (
            not isinstance(selector, str) or not selector.strip()
        ):
            raise ValueError(
                f"drive.steps {action} entry needs a non-empty selector (got {selector!r}) "
                "— tap-element matches an accessibility label; type enters into it; "
                "send-action a target-action selector; call a method name"
            )
        text = item.get("text")
        if action == "type" and not isinstance(text, str):
            raise ValueError(f"drive.steps type entry needs a string 'text' (got {text!r})")
        steps.append(
            DriveStep(
                action=action,
                x=float(item["x"]) if item.get("x") is not None else None,
                y=float(item["y"]) if item.get("y") is not None else None,
                secs=float(item.get("secs", 1.0)),
                selector=str(selector) if selector is not None else None,
                target=str(item["target"]) if item.get("target") is not None else None,
                index=int(item.get("index", 0)),
                text=str(text) if text is not None else None,
            )
        )
    return tuple(steps)


@dataclass(frozen=True)
class DokimosConfig:
    golden_name: str = "dokimos-golden"
    variant: str = "jb"
    frida: bool = True
    # The vphone 2.x Core Bundle version preflight pins against.
    bundle_version_pin: str | None = "2.19.0"
    # Opt-in Frida deep mode: in-app hooks for plaintext request capture and
    # keychain writes (and pinning bypass). Needs frida_server to point at a
    # frida-server binary for the guest's architecture.
    frida_deep: bool = False
    frida_server: Path | None = None
    # Hard bound (seconds) on any single Frida attach/load/scan in deep mode. A
    # wedged frida-server otherwise blocks the whole assessment forever; on
    # timeout the deep phase is abandoned and the run degrades.
    frida_timeout: float = 90.0
    # Opt-in URL-scheme fuzzing. Off because opening the app's own scheme on the
    # guest raises an undismissable "Open in <app>?" confirmation.
    url_scheme_fuzz: bool = False
    install_route: str = "auto"  # auto | trollstore | ldid
    # Guest transport: auto (direct, fall back to the Apple-ssh relay on a
    # Local Network Privacy EHOSTUNREACH) | direct (never relay) | relay.
    transport: str = "auto"
    # Guest state: poll (request/response; the default) | stream (push) | auto.
    guest_state: str = "poll"
    # Guest control: 2x (vphone 2.x vphoned API; the default) | 1x (legacy
    # Frida/SSH sense layer, retained for parity during the migration).
    control: str = "2x"
    # vphone 2.x floor: when control=2x and the machine is absent, create it from
    # a template with these IPSW sources (a cached template clones in seconds).
    iphone_source: str | None = None
    cloudos_source: str | None = None
    device: str = "iPhone17,3"
    ssh: SshConfig = field(default_factory=SshConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    vphone_root: Path | None = None
    drive_steps: tuple[DriveStep, ...] = ()
    sast_exclude: tuple[str, ...] = ()
    agent_run_max_reads: int = 400
    agent_run_max_taps: int = 200
    agent_run_wall_secs: int = 3600


def load_config(path: Path | None = None) -> DokimosConfig:
    cfg = DokimosConfig()
    candidates = [path] if path else [Path.cwd() / CONFIG_FILENAME]
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            data = tomllib.loads(candidate.read_text())
            ssh_data = data.pop("ssh", {})
            proxy_data = data.pop("proxy", {})
            if "confdir" in proxy_data:
                # TOML carries a string; the field is a Path — convert here so
                # a str never leaks into cfg.proxy.confdir.
                proxy_data["confdir"] = Path(str(proxy_data["confdir"]))
            if "frida_server" in data:
                data["frida_server"] = Path(str(data["frida_server"]))
            drive_data = data.pop("drive", {})
            sast_data = data.pop("sast", {})
            agent_data = data.pop("agent", {})
            known = {k: v for k, v in data.items() if k in DokimosConfig.__dataclass_fields__}
            cfg = replace(
                cfg,
                **known,
                ssh=replace(cfg.ssh, **ssh_data),
                proxy=replace(cfg.proxy, **proxy_data),
                drive_steps=_drive_steps(drive_data),
                sast_exclude=tuple(str(x) for x in sast_data.get("exclude", [])),
                agent_run_max_reads=int(agent_data.get("run_max_reads", 400)),
                agent_run_max_taps=int(agent_data.get("run_max_taps", 200)),
                agent_run_wall_secs=int(agent_data.get("run_wall_secs", 3600)),
            )
            break
    if cfg.guest_state not in GUEST_STATE_MODES:
        raise ValueError(
            f"guest_state {cfg.guest_state!r} is not one of {GUEST_STATE_MODES} — "
            "poll (request/response) | stream (push) | auto"
        )
    if cfg.control not in CONTROL_MODES:
        raise ValueError(
            f"control {cfg.control!r} is not one of {CONTROL_MODES} — "
            "1x (Frida/SSH sense layer) | 2x (vphone 2.x vphoned API)"
        )
    env_root = os.environ.get("VPHONE_ROOT")
    if env_root:
        cfg = replace(cfg, vphone_root=Path(env_root))
    if cfg.vphone_root is None:
        cfg = replace(cfg, vphone_root=Path.home() / ".vphone")
    return cfg


def mitm_confdir(cfg: DokimosConfig) -> Path:
    """Use the configured proxy directory or the Dokimos-specific default."""
    return cfg.proxy.confdir or Path.home() / ".dokimos" / "mitm"
