"""Manage one MCP VM session and its guest handles."""

from __future__ import annotations

import functools
import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import replace
from itertools import count
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig, load_config
from dokimos.env.elements import Element, ElementBridge, classify_screen, lock_state
from dokimos.env.guest import (
    VmMetadataCollector,
    _ps_hit,
    _tail_marker,
    collect_vm_metadata,
    launch_app,
)
from dokimos.env.lifecycle import foreign_running_vms, vm_image_held
from dokimos.evidence.atomic import staging_file
from dokimos.evidence.store import RunStore
from dokimos.evidence.store import runs_root as _runs_root
from dokimos.pipeline.drive import dismiss_setup_overlay


def _tool[**P](method: Callable[P, dict]) -> Callable[P, dict]:
    """The tool boundary: exceptions become diagnosis-carrying error dicts."""

    @functools.wraps(method)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> dict:
        try:
            return method(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 — the boundary itself
            diagnosis = getattr(exc, "diagnosis", None) or f"{type(exc).__name__}: {exc}"
            return {"error": str(exc), "diagnosis": str(diagnosis)}

    return wrapped


def _row(element: Element) -> dict:
    x, y, w, h = element.frame
    return {
        "label": element.label,
        "cls": element.cls,
        "frame": [x, y, w, h],
        "depth": element.depth,
        "hidden": element.hidden,
    }


def _real_sock(vm: str, cfg: DokimosConfig) -> Any:
    from dokimos.env.socket import VphoneSocket

    root = cfg.vphone_root or Path.home() / ".vphone"
    return VphoneSocket(root / "VMs" / vm / "vphone.sock")


def _real_bridge(ip: str, cfg: DokimosConfig, *, ssh: Any = None) -> ElementBridge:
    from dokimos.env.frida import ForwardedFrida

    # Share the session’s root SSH connection for Frida recovery.
    return ElementBridge(ForwardedFrida(ip, replace(cfg.ssh, user="root")), ssh=ssh)


def _real_ssh(ip: str, cfg: DokimosConfig) -> Any:
    from dokimos.env.ssh import connect

    return connect(ip, replace(cfg.ssh, user="root"))


def _recover_run_dir(vm_name: str) -> Path | None:
    return RunStore(_runs_root()).latest_for_vm(vm_name)


# Bound the display recovery presses and verify launch independently of screenshots.
_RECOVERY_ROUNDS = 2
_RECOVERY_PRESSES = 2
_RECOVERY_SETTLE = 1.0
_DEGRADED_MESSAGE = "screen/input unavailable — not drivable"


class VmSession:
    """Constructor seams (``sock_factory``/``bridge_factory``/``ssh_factory``,
    the ForwardedFrida test style) inject fakes; the defaults build the real
    env-layer handles — never subprocess vphone-cli. Handles are lazy
    singletons, rebuilt when the session moves to a new VM."""

    def __init__(
        self,
        *,
        sock_factory: Callable[[], Any] | None = None,
        bridge_factory: Callable[[], Any] | None = None,
        ssh_factory: Callable[[], Any] | None = None,
        scratch: Path | None = None,
        config: DokimosConfig | None = None,
        screen_guard_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._factories = {
            "sock": sock_factory,
            "bridge": bridge_factory,
            "ssh": ssh_factory,
            "screen_guard": screen_guard_factory,
        }
        self._config = config
        self._scratch = scratch
        self._vm: str | None = None
        self._ip: str | None = None
        self._handles: dict[str, Any] = {}
        self._bounds: tuple[float, float] | None = None  # window pixels, elements()
        self._last_rows: list[dict] = []
        self._discovered = False  # vm_discover grounds send_action/call
        self._shots = count()
        self._reads = count()  # numbering for agent evidence artifacts
        self._run_dir: Path | None = None  # install() sets it; _adopt clears it
        self._usage = {"reads": 0, "taps": 0, "started": time.monotonic()}

    def _require(self) -> tuple[str, str]:
        if self._vm is None or self._ip is None:
            raise RuntimeError("no VM in this session — call vm_ensure (or vm_install) first")
        return self._vm, self._ip

    def _cfg(self) -> DokimosConfig:
        if self._config is None:
            self._config = load_config()
        return self._config

    def _scratch_dir(self) -> Path:
        if self._scratch is None:
            self._scratch = Path(tempfile.mkdtemp(prefix="dokimos-vm-"))
        return self._scratch

    def _handle(self, name: str, real: Callable[[], Any]) -> Any:
        if name not in self._handles:
            factory = self._factories.get(name) or real
            self._handles[name] = factory()
        return self._handles[name]

    def sock(self) -> Any:
        # `_require` runs inside the default lambda only — injected factories
        # (tests, or a session with its own handles) need no VM of our own.
        return self._handle("sock", lambda: _real_sock(self._require()[0], self._cfg()))

    def screen_guard(self) -> Any:
        # Recreate the input guard when adopting a VM.
        from dokimos.env.screen import ScreenGuard, converge_home

        def probe() -> str:
            return str(classify_screen(self.bridge(), self.ssh())["screen"])

        return self._handle(
            "screen_guard",
            lambda: ScreenGuard(
                self.sock(),
                screen=probe,
                converge=lambda sock: converge_home(sock, probe=lambda: lock_state(self.ssh())),
            ),
        )

    def bridge(self) -> Any:
        return self._handle(
            "bridge", lambda: _real_bridge(self._require()[1], self._cfg(), ssh=self.ssh())
        )

    def ssh(self) -> Any:
        return self._handle("ssh", lambda: _real_ssh(self._require()[1], self._cfg()))

    def _adopt(self, vm: str, ip: str) -> None:
        """Switch VMs and release handles from the previous guest."""
        old_bridge = self._handles.get("bridge")
        if old_bridge is not None:
            with suppress(Exception):  # a dead bridge must never block adoption
                old_bridge.close()
        self._vm, self._ip = vm, ip
        self._handles.clear()
        self._bounds, self._last_rows = None, []
        self._run_dir = None

    def usage(self) -> dict:
        return {
            "reads": self._usage["reads"],
            "taps": self._usage["taps"],
            "wall_secs": int(time.monotonic() - self._usage["started"]),
        }

    def _budget_refused(self) -> dict | None:
        cfg = self._cfg()
        spent = self.usage()
        ceilings = {
            "reads": cfg.agent_run_max_reads,
            "taps": cfg.agent_run_max_taps,
            "wall_secs": cfg.agent_run_wall_secs,
        }
        for axis, ceiling in ceilings.items():
            # >=, checked BEFORE the work: exactly `ceiling` calls ever execute —
            # the call that would be number ceiling+1 is refused having done none
            # (check-after-increment would perform the read then discard it).
            if spent[axis] >= ceiling:
                return {
                    "error": f"agent run budget exhausted ({axis} {spent[axis]}/{ceiling})",
                    "diagnosis": "This run reached its tool budget. Record outcomes via "
                    "agent_record_finding and stop; budget exhaustion is a recorded "
                    "outcome, never silent.",
                }
        return None

    @contextmanager
    def _evidence_activity(self) -> Iterator[Path | None]:
        run_dir = self._run_dir
        activity = RunStore(run_dir.parent).activity() if run_dir is not None else nullcontext()
        with activity:
            if run_dir is not None and not run_dir.is_dir():
                raise RuntimeError(f"run evidence directory is no longer available: {run_dir}")
            yield run_dir

    def _save_evidence(
        self, run_dir: Path | None, rel: str, write: Callable[[Path], object]
    ) -> tuple[Path, str | None]:
        base = run_dir / "evidence" if run_dir is not None else self._scratch_dir()
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with staging_file(target) as staged:
            write(staged)
            path = target
            for suffix in count(2):
                try:
                    # Publish complete bytes and claim the name in one step.
                    os.link(staged, path)
                except FileExistsError:
                    collision = f"-{suffix}"
                    limit = os.pathconf(target.parent, "PC_NAME_MAX")
                    # Artifact names contain only ASCII, so lengths are in bytes.
                    stem_limit = limit - len(collision) - len(target.suffix)
                    stem = target.stem[:stem_limit] if limit > 0 else target.stem
                    path = target.with_stem(f"{stem}{collision}")
                else:
                    break
        return path, path.relative_to(run_dir).as_posix() if run_dir is not None else None

    # -- tools --

    # --- async VM provisioning (vm_ensure returns immediately; poll vm_status) --

    _vm_provision_thread: threading.Thread | None = None
    _vm_provision_result: dict | None = None
    _install_thread: threading.Thread | None = None
    _install_result: dict | None = None

    def _provision(self) -> None:
        """Prepare the guest in a worker so the MCP request can return immediately."""
        from dokimos.env.lifecycle import clone_for_assessment
        from dokimos.env.screen import converge_home
        from dokimos.env.vphone_cli import VphoneCLI

        try:
            cfg = self._cfg()
            name, ip = clone_for_assessment(
                VphoneCLI(version_pin=cfg.vphone_cli_version_pin),
                cfg,
                "mcp",
                run_logs=self._scratch_dir() / "logs",
            )
            self._adopt(name, ip)
            # Converge the screen to HOME (wake + unlock) from the lock probe.
            sock = self.sock()
            converge_home(sock, probe=lambda: lock_state(self.ssh()), settle=2.0)
            # Dismiss any setup nag
            try:
                overlay = dismiss_setup_overlay(self.bridge(), self.sock())
            except Exception as exc:  # noqa: BLE001 — the nag must never block
                overlay = {"error": f"{type(exc).__name__}: {exc}"}
            self._vm_provision_result = {
                "status": "ready",
                "vm": name,
                "ip": ip,
                "screen": "home",
                "overlay": overlay,
            }
        except Exception as exc:  # noqa: BLE001 — surfaced via vm_status
            payload = {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
                "diagnosis": str(getattr(exc, "diagnosis", "")),
            }
            running = getattr(exc, "running_vms", None)
            if running:
                payload["running_vms"] = running
            self._vm_provision_result = payload

    def _provisioning_busy(self) -> bool:
        """One flight at a time across both async phases (ensure/install)."""
        return any(
            t is not None and t.is_alive()
            for t in (self._vm_provision_thread, self._install_thread)
        )

    def _install(self, ipa: Path) -> None:
        """run_install off the tool thread (the vm_ensure pattern): a
        ~6-minute install must survive the MCP client's 30s timeout without
        the client re-invoking and starting a second pipeline."""
        from dokimos.pipeline.install import run_install

        try:
            outcome = run_install(ipa, self._cfg(), vm_name=self._vm)
            self._adopt(outcome.vm_name, outcome.guest_ip)
            self._run_dir = Path(outcome.run_dir)
            # The run begins here: a fresh run legitimately restarts the budget
            # (keyed to the run, not the VM — see _adopt).
            self._usage = {"reads": 0, "taps": 0, "started": time.monotonic()}
            self._install_result = {
                "status": "ready",
                "run_dir": str(outcome.run_dir),
                "manifest": str(outcome.manifest_path),
                "vm": outcome.vm_name,
                "ip": outcome.guest_ip,
                "traffic_verified": outcome.traffic_verified,
            }
        except Exception as exc:  # noqa: BLE001 — surfaced via vm_status
            payload = {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
                "diagnosis": str(getattr(exc, "diagnosis", "")),
            }
            running = getattr(exc, "running_vms", None)  # guard refusal (M1)
            if running:
                payload["running_vms"] = running
            self._install_result = payload

    @_tool
    def ensure(self) -> dict:
        """Start provisioning a fresh VM (async — returns immediately).
        Poll vm_status() until it returns {"status": "ready"}."""
        if self._vm_provision_thread is not None and self._vm_provision_thread.is_alive():
            return {"status": "provisioning", "hint": "poll vm_status"}
        if self._provisioning_busy():  # here only the install thread can be live
            return {
                "status": "busy",
                "hint": "provisioning refused — an install is in flight; poll vm_status",
            }
        self._vm_provision_result = None
        self._install_result = None
        self._vm_provision_thread = threading.Thread(target=self._provision, daemon=True)
        self._vm_provision_thread.start()
        return {"status": "provisioning", "hint": "poll vm_status until ready"}

    @_tool
    def vm_status(self) -> dict:
        """Poll the async phases: installing | provisioning | ready | failed."""
        if self._install_thread is not None and self._install_thread.is_alive():
            return {"status": "installing"}
        if self._install_result is not None:
            return self._install_result
        if self._vm_provision_thread is not None and self._vm_provision_thread.is_alive():
            return {"status": "provisioning"}
        if self._vm_provision_result is not None:
            return self._vm_provision_result
        # No provisioning started — report the session state
        if self._vm is not None:
            return {"status": "ready", "vm": self._vm, "ip": self._ip}
        return {"status": "no-vm", "hint": "call vm_ensure to start provisioning"}

    @_tool
    def install(self, ipa: Path) -> dict:
        """Start the install pipeline in the background (the vm_ensure
        pattern) and return immediately; poll vm_status() for
        {"status": "ready"}."""
        if self._provisioning_busy():
            return {"status": "busy", "hint": "poll vm_status — one flight at a time"}
        self._install_result = None
        self._install_thread = threading.Thread(target=self._install, args=(ipa,), daemon=True)
        self._install_thread.start()
        return {"status": "installing", "hint": "poll vm_status until ready"}

    @_tool
    def rebind(self, vm_name: str | None = None) -> dict:
        """Re-adopt a running assessment VM after this session lost its
        bindings (client timeout, server restart) — idempotent. With no name,
        adopts the single running non-golden VM; ambiguity is the operator's
        to resolve. Usage restarts only when the rebind adopts a NEW VM — a
        self-rebind keeps the run's counters (usage is keyed to the run, the
        _adopt invariant) — and the result's budget note says which."""
        if self._provisioning_busy():
            return {
                "error": "refused: a provisioning/install thread is live",
                "diagnosis": "rebind adopts an idle VM — poll vm_status and "
                "retry after it settles.",
            }
        cfg = self._cfg()
        root = cfg.vphone_root or Path.home() / ".vphone"
        if vm_name is None:
            running = foreign_running_vms(root, cfg.golden_name)
            if not running:
                return {
                    "error": "nothing to rebind: no running assessment VM",
                    "diagnosis": "call vm_ensure to provision a fresh one, or "
                    "pass vm_name explicitly.",
                }
            if len(running) > 1:
                return {
                    "error": f"ambiguous: {len(running)} running VMs",
                    "running_vms": running,
                    "diagnosis": "pass vm_name with one of the listed VMs, or "
                    "`dokimos env clean` the strays.",
                }
            vm_name = running[0]
        if vm_name == cfg.golden_name:
            return {
                "error": f"refusing to rebind the golden VM {vm_name!r}",
                "diagnosis": "the golden is the read-only template — rebind "
                "adopts assessment clones (vm_ensure makes them).",
            }
        vm_dir = root / "VMs" / vm_name
        if not vm_dir.is_dir() or not vm_image_held(vm_dir):
            return {
                "error": f"{vm_name} is not a running VM bundle",
                "diagnosis": "rebind adopts RUNNING assessment VMs; check the "
                "name or use vm_ensure.",
            }
        from dokimos.env.guest import GuestLocator

        # A re-adopted VM's DHCP lease may have moved since the lost session —
        # locate the RUNNING guest's current address by name (install.py rule).
        log_path = self._scratch_dir() / "logs" / "vm-rebind.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ip = GuestLocator(None, root / "VMs").resolve(vm_name, log_path, timeout=180)
        fresh_vm = self._vm != vm_name  # before _adopt overwrites it
        self._adopt(vm_name, ip)
        # Discard stale async results so vm_status reports the rebound VM.
        self._install_result = None
        self._vm_provision_result = None
        run_dir = _recover_run_dir(vm_name)
        self._run_dir = run_dir
        if fresh_vm:
            # Keep the existing budget when rebinding the same VM.
            self._usage = {"reads": 0, "taps": 0, "started": time.monotonic()}
        return {
            "ok": True,
            "vm": vm_name,
            "ip": ip,
            "run_dir": str(run_dir) if run_dir is not None else None,
            "run_dir_recovered": run_dir is not None,
            "budget": (
                "restarted — the lost session's usage is unknowable"
                if fresh_vm
                else "kept — same VM re-adopted"
            ),
        }

    def _launch_route(self, bundle_id: str) -> dict[str, str]:
        """One launch attempt over the sock-free routes (uiopen → frida spawn)."""
        return launch_app(self.ssh(), bundle_id, getattr(self.bridge(), "host", None))

    def _dismiss_overlay_best_effort(self) -> dict:
        try:
            return dismiss_setup_overlay(self.bridge(), self.sock())
        except Exception as exc:  # noqa: BLE001 — the nag must never block launch
            return {"dismissed": False, "presented": None, "error": f"{type(exc).__name__}: {exc}"}

    @_tool
    def launch(self, bundle_id: str) -> dict:
        """Launch the app, then attempt bounded display recovery if needed."""
        launched = self._launch_route(bundle_id)  # both-routes-dead raises → error dict
        overlay = self._dismiss_overlay_best_effort()
        state: dict[str, Any] = classify_screen(self.bridge(), self.ssh())
        for _ in range(_RECOVERY_ROUNDS):
            if state.get("frontmost") == bundle_id:
                break
            try:
                for _press in range(_RECOVERY_PRESSES):
                    self.sock().key("home")
                    time.sleep(_RECOVERY_SETTLE)
            except Exception:  # noqa: BLE001 — parked sock queue: not fatal to launch
                break
            launched = self._launch_route(bundle_id)  # relaunch AFTER presses
            state = classify_screen(self.bridge(), self.ssh())
        front = state.get("frontmost") == bundle_id
        # New frontmost app or degraded-but-running: stale window bounds would
        # ground fractional taps against the previous app — same reset as _adopt.
        self._bounds, self._last_rows = None, []
        self.screen_guard().report_effect(front)
        result: dict[str, Any] = {
            "ok": front,
            "bundle_id": bundle_id,
            "route": launched["route"],
            "screen": state,
            "overlay": overlay,
        }
        if not front:
            result["degraded"] = _DEGRADED_MESSAGE
            # rc-0 uiopen proves nothing (uiopen-root-cause); ps or a frida-spawn
            # pid are the honest liveness proofs.
            result["ok"] = bool(
                _ps_hit(self.ssh(), _tail_marker(bundle_id)) or launched["route"] == "frida-spawn"
            )
        return result

    @_tool
    def screenshot(self) -> dict:
        with self._evidence_activity() as run_dir:
            rel = f"agent/screenshot-{next(self._shots)}.png"
            path, evidence = self._save_evidence(
                run_dir, rel, lambda path: self.sock().screenshot(path=str(path))
            )
            return {"ok": True, "path": str(path), "evidence": evidence}

    @_tool
    def elements(self) -> dict:
        refused = self._budget_refused()
        if refused:
            return refused
        with self._evidence_activity() as run_dir:
            screen = classify_screen(self.bridge(), self.ssh())
            found = self.bridge().elements()
            self._last_rows = [_row(e) for e in found]
            # Window extent in guest pixels (the sock tap space): the grounding
            # for fractional taps — element frames already carry the scale.
            right = max((e.frame[0] + e.frame[2] for e in found), default=0.0)
            bottom = max((e.frame[1] + e.frame[3] for e in found), default=0.0)
            self._bounds = (right, bottom) if found else None
            self._usage["reads"] += 1
            response: dict[str, Any] = {"screen": screen, "elements": self._last_rows}
            if run_dir is not None:
                rel = f"agent/elements-{next(self._reads)}.json"
                _, evidence = self._save_evidence(
                    run_dir, rel, lambda path: path.write_text(json.dumps(response, indent=2))
                )
                response["evidence"] = evidence
            return response

    @_tool
    def tap_element(self, label: str) -> dict:
        refused = self._budget_refused()
        if refused:
            return refused
        self.screen_guard().before_input()
        wanted = label.casefold()
        hit: Element | None = next(
            (e for e in self.bridge().elements() if _matches(e, wanted)), None
        )
        if hit is None:
            return {
                "error": f"no tappable element labelled {label!r}",
                "diagnosis": "A case-insensitive label match over a fresh element read "
                "found nothing (absent or hidden). The last elements read is attached "
                "for triage; screenshot to see the live screen.",
                "elements": self._last_rows,
            }
        x, y, w, h = hit.frame
        center = (x + w / 2, y + h / 2)
        self.sock().tap(*center)
        self._usage["taps"] += 1
        return {"ok": True, "label": label, "tapped": list(center)}

    @_tool
    def tap(self, x: float, y: float) -> dict:
        refused = self._budget_refused()
        if refused:
            return refused
        self.screen_guard().before_input()
        if self._bounds is None:
            return {
                "error": "fractional tap refused: no elements() read in this session",
                "diagnosis": "Grounded taps only — call vm_elements first; its window "
                "bounds turn fractional coordinates into pixels.",
            }
        width, height = self._bounds
        pixel = (x * width, y * height)
        self.sock().tap(*pixel)
        self._usage["taps"] += 1
        return {"ok": True, "tapped": list(pixel)}

    @_tool
    def discover(self) -> dict:
        """The app's action map — every control's target-action pairs (labels
        optional) plus the app delegate's methods. Grounds send_action/call."""
        refused = self._budget_refused()
        if refused:
            return refused
        response = self.bridge().discover()
        self._discovered = True
        self._usage["reads"] += 1
        return response

    @_tool
    def send_action(self, selector: str, index: int = 0) -> dict:
        """Fire a control's own target-action (by action selector name, else by
        accessibility label) — no tap/coords. Requires a vm_discover read."""
        refused = self._budget_refused()
        if refused:
            return refused
        if not self._discovered:
            return {
                "error": "send-action refused: no vm_discover read in this session",
                "diagnosis": "Call vm_discover first; its action map names the controls.",
            }
        ctrl = self.bridge().control(selector, index=index)
        if ctrl is None:
            return {
                "error": f"no control matches {selector!r}",
                "diagnosis": "Call vm_discover to list the controls' action selectors.",
            }
        events = 0
        for action in ctrl.get("actions", []):
            events |= int(action.get("events") or 0)
        self.bridge().send_action(str(ctrl["ptr"]), events or (1 << 6))
        self._usage["taps"] += 1
        return {"ok": True, "cls": ctrl.get("cls"), "label": ctrl.get("label"), "events": events}

    @_tool
    def call(self, selector: str, target: str | None = None) -> dict:
        """Invoke a method (selector) on the app delegate (default) or the
        index-th instance of a class on screen. Requires a vm_discover read."""
        refused = self._budget_refused()
        if refused:
            return refused
        if not self._discovered:
            return {
                "error": "call refused: no vm_discover read in this session",
                "diagnosis": "Call vm_discover first.",
            }
        recv = (
            self.bridge().app_delegate()
            if target in (None, "app", "delegate")
            else self.bridge().find_object(target)
        )
        if recv is None:
            return {
                "error": f"no receiver for target {target!r}",
                "diagnosis": 'Use target="app" for the app delegate, or a class name on screen.',
            }
        self.bridge().call_selector(str(recv["ptr"]), selector)
        self._usage["taps"] += 1
        return {"ok": True, "selector": selector, "cls": recv.get("cls")}

    @_tool
    def swipe(self, x1: float, y1: float, x2: float, y2: float, ms: int = 300) -> dict:
        refused = self._budget_refused()
        if refused:
            return refused
        self.screen_guard().before_input()
        if self._bounds is None:
            return {
                "error": "fractional swipe refused: no elements() read in this session",
                "diagnosis": "Grounded gestures only — call vm_elements first; its "
                "window bounds turn fractional coordinates into pixels.",
            }
        width, height = self._bounds
        pixels = (x1 * width, y1 * height, x2 * width, y2 * height)
        self.sock().swipe(*pixels, ms=ms)
        return {"ok": True, "swiped": list(pixels), "ms": ms}

    @_tool
    def type_text(self, text: str, label: str) -> dict:
        """Type `text` into the editable element labelled `label`."""
        refused = self._budget_refused()
        if refused:
            return refused
        self.screen_guard().before_input()
        if not text:
            return {
                "error": "refusing to type empty text",
                "diagnosis": "an empty string verifies trivially — type real content",
            }
        wanted = label.casefold()
        found = self.bridge().elements()
        hit: Element | None = next((e for e in found if _matches(e, wanted) and e.ptr), None)
        if hit is None:
            # The fresh read this call just took is the triage truth — keep it
            # (and ground future taps off it), never the pre-call rows.
            self._last_rows = [_row(e) for e in found]
            return {
                "error": f"no element labelled {label!r} to type into",
                "diagnosis": "A case-insensitive label match over a fresh element read "
                "found nothing (absent, hidden, or pointerless). The last elements "
                "read is attached; screenshot to see the live screen.",
                "elements": self._last_rows,
            }
        result = self.bridge().focus_insert(hit.ptr, text)
        read_back = str(result.get("text") or "")
        if text not in read_back:
            return {
                "error": "typing not verified: field read-back does not contain the text",
                "diagnosis": "insertText ran but the field did not retain it — the "
                "element may not be an editable text field, or the keyboard is not "
                "attached. Read-back attached; screenshot to see the field.",
                "read_back": read_back,
            }
        return {"ok": True, "label": label, "read_back": read_back}

    @_tool
    def webview_text(self) -> dict:
        """URL + page text of the frontmost app's first WKWebView."""
        refused = self._budget_refused()
        if refused:
            return refused
        with self._evidence_activity() as run_dir:
            result = self.bridge().webview_text()
            self._usage["reads"] += 1
            if run_dir is not None:
                rel = f"agent/webview-{next(self._reads)}.json"
                _, evidence = self._save_evidence(
                    run_dir, rel, lambda path: path.write_text(json.dumps(result, indent=2))
                )
                result["evidence"] = evidence
            return result

    @_tool
    def key(self, name: str) -> dict:
        refused = self._budget_refused()
        if refused:
            return refused
        self.sock().key(name)
        return {"ok": True}

    @_tool
    def capture(self, collector: str, name: str) -> dict:
        """Save the output of an approved guest metadata collector as run evidence."""
        try:
            selected = VmMetadataCollector(collector)
        except ValueError:
            return {
                "error": "unknown VM metadata collector",
                "diagnosis": f"Choose {' or '.join(VmMetadataCollector)}.",
            }
        with self._evidence_activity() as run_dir:
            if run_dir is None:
                return {
                    "error": "no run in this session — call vm_install first",
                    "diagnosis": "capture artifacts are run evidence; without a run "
                    "dir there is nowhere honest to put them.",
                }
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "capture"
            command, rc, out, err = collect_vm_metadata(self.ssh(), selected)
            rel = f"agent/capture-{safe}.txt"
            contents = f"$ {command}\n[rc={rc}]\n--- stdout ---\n{out}\n--- stderr ---\n{err}\n"
            _, evidence = self._save_evidence(run_dir, rel, lambda path: path.write_text(contents))
            return {"ok": rc == 0, "rc": rc, "evidence": evidence}


def _matches(element: Element, wanted: str) -> bool:
    label = element.label
    return label is not None and label.casefold() == wanted and not element.hidden
