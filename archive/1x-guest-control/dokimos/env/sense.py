"""Collect bounded Frida signals for drive diagnostics."""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

from dokimos.env.elements import (
    ELEMENTS_JS,
    Element,
    ElementBridge,
    _element,
    labelled_count,
    lock_state,
)
from dokimos.env.frida import FridaError
from dokimos.env.guest import _ps_hit


class SenseError(Exception):
    """Environment failure (frida-server unreachable, SSH dead) — aborts the
    drive with a diagnosis; never a "not satisfied", never dropped."""

    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


class SenseTimeout(Exception):
    """Honest fail-fast: the semantic condition never held within the
    budget. `history` carries every sample; `on_timeout` has already dumped
    evidence before this raises."""

    def __init__(self, message: str, *, diagnosis: str, history: Sequence[object]):
        super().__init__(message)
        self.diagnosis = diagnosis
        self.history = history


def wait_until[T](
    probe: Callable[[], T],
    satisfied: Callable[[T], bool],
    *,
    budget: float,
    poll: float = 5.0,
    on_timeout: Callable[[Sequence[T]], None] | None = None,
    recover: Callable[[T], bool] | None = None,
    max_recoveries: int = 2,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> T:
    """Poll ``probe`` until ``satisfied`` holds, within ``budget`` seconds.

    Reads BEFORE the deadline check so a zero budget still reads once.
    ``recover(sample)`` is a repair the CALLER runs at its own recovery
    points (the closure decides from the sample whether to act); a True
    return counts against ``max_recoveries``. Recovery NEVER extends the
    budget. On timeout, ``on_timeout(history)`` dumps evidence first, then
    SenseTimeout raises. Exceptions from ``probe`` propagate unchanged —
    an environment failure is an abort, not a reading.
    """
    deadline = clock() + budget
    history: list[T] = []
    recoveries = 0
    while True:
        sample = probe()
        history.append(sample)
        if satisfied(sample):
            return sample
        if recover is not None and recoveries < max_recoveries and recover(sample):
            recoveries += 1
        if clock() >= deadline:
            if on_timeout is not None:
                on_timeout(history)
            raise SenseTimeout(
                f"condition not met within {budget:g}s ({len(history)} polls)",
                diagnosis=(
                    f"waited {budget:g}s over {len(history)} polls; the condition "
                    "never held. Every channel's last state is in the evidence "
                    "dump in the run directory."
                ),
                history=history,
            )
        sleep(poll)


@dataclass(frozen=True)
class GuestSnapshot:
    """The drive's view of the guest, however it was obtained.

    `source` names the mechanism actually backing it ("poll", or
    "poll (stream fell back: …)"); the drive never branches on it for
    correctness, only to write the diagnosis.
    """

    source: str
    alive: bool
    pid: str  # '' when the marker is absent from ps
    lock_state: bool | None  # True locked/blanked, False awake, None unknown
    foreground: str | None  # frontmost bundle id
    active: bool  # the target app is active
    tree_labels: int | None  # labelled element count; None = unknown
    tree_ready: bool  # active AND a non-empty labelled tree
    updated_at: float  # host monotonic time of the newest backing event/read


@dataclass(frozen=True)
class GuestEvent:
    """One pushed state change. Both clocks ride it; v1 does no offset math."""

    kind: str  # layout | tree_ready | lifecycle | lock | detached
    t_guest: float  # guest Date.now() ms
    t_host: float  # host monotonic time at receive
    data: dict


class GuestState(Protocol):
    """What the drive needs to know about the guest — never how it was read.

    A `PollingGuestState` answers by asking; a `StreamingGuestState` folds
    pushed events into a mirror and reconciles by asking when stale. The drive
    depends on this, not the mechanism.
    """

    source: str

    def snapshot(self) -> GuestSnapshot: ...

    def wait_for(
        self,
        pred: Callable[[GuestSnapshot], bool],
        *,
        budget: float,
        poll: float = 0.25,
    ) -> GuestSnapshot: ...

    def events(self) -> list[GuestEvent]: ...

    def lock_probe(self) -> Callable[[], bool | None]: ...

    def close(self) -> None: ...


class PollingGuestState:
    """Request/response guest state — today's reads behind the seam.

    The default and the stream's fallback: liveness from the process table,
    lock from the notifyutil probe, foreground from the frontmost query, and
    readiness from a labelled element read.
    """

    def __init__(
        self,
        host: Any,
        ssh: Any,
        marker: str,
        *,
        bundle_id: str | None = None,
        bridge: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._host = host
        self._ssh = ssh
        self._marker = marker
        self._bundle_id = bundle_id
        self._bridge = bridge
        self._clock = clock
        self.source = "poll"

    def snapshot(self) -> GuestSnapshot:
        line = _ps_hit(self._ssh, self._marker)
        pid = line.split()[0] if line else ""
        locked = lock_state(self._ssh)
        foreground: str | None = None
        labels: int | None = None
        if self._bridge is not None:
            try:
                foreground = self._bridge.frontmost_bundle_id()
            except Exception:  # noqa: BLE001 — a flake is unknown, never a guess
                foreground = None
            try:
                labels = labelled_count(self._bridge.elements(process=self._marker))
            except Exception:  # noqa: BLE001
                labels = None
        active = bool(pid) and (
            self._bundle_id is None or (foreground is not None and foreground == self._bundle_id)
        )
        return GuestSnapshot(
            source=self.source,
            alive=bool(pid),
            pid=pid,
            lock_state=locked,
            foreground=foreground,
            active=active,
            tree_labels=labels,
            tree_ready=active and bool(labels),
            updated_at=self._clock(),
        )

    def wait_for(
        self,
        pred: Callable[[GuestSnapshot], bool],
        *,
        budget: float,
        poll: float = 0.25,
    ) -> GuestSnapshot:
        return wait_until(self.snapshot, pred, budget=budget, poll=poll)

    def events(self) -> list[GuestEvent]:
        return []

    def lock_probe(self) -> Callable[[], bool | None]:
        return lambda: lock_state(self._ssh)

    def close(self) -> None:
        return None


RENDERED = "rendered"
WEDGED = "wedged"
DEAD = "dead"


@dataclass(frozen=True)
class RenderSample:
    """One render sample. None marks an unavailable channel."""

    pid: str  # '' when the marker is absent from ps
    layout_hits: int | None  # channel 1: layoutSubviews hits since attach
    commit_cycles: int | None  # channel 2: post-CA-commit boundaries seen
    ax_rows: int | None  # channel 3: in-process AX accessor row count
    walk_rows: int  # corroborator: element-walk row count
    walk_hollow: bool  # corroborator: the 4-row hollow-shell signature
    frontmost: str | None  # ownership (separate gate, never sufficient)
    handshake: tuple[str, ...]  # app-side scene events fired since attach


def render_verdict(sample: RenderSample) -> str:
    """Classify rendering using layout and commit signals."""
    if not sample.pid:
        return DEAD
    if (sample.layout_hits or 0) > 0 and (sample.commit_cycles or 0) > 0:
        return RENDERED
    return WEDGED


_HOLLOW_CLASSES = ("UIWindow", "UITransitionView", "UIDropShadowView")


def _is_hosting_view(cls: str) -> bool:
    """Match the SwiftUI hosting view class, including mangled names."""
    return "_UIHostingView" in cls or "UIHostingView" in cls


def hollow_shell(rows: Sequence[Element]) -> bool:
    """Identify the expected app shell when its content view has no children."""
    if len(rows) != 4:
        return False
    head = tuple(row.cls for row in rows[:3])
    return head == _HOLLOW_CLASSES and _is_hosting_view(rows[3].cls)


SENSE_JS = r"""
'use strict';
// Check that a selector resolves to a real implementation before attaching a hook.
let initError = null;
let objc_getClass, sel_registerName, class_getInstanceMethod, method_getImplementation;
let object_getClass, class_getName;
let msg_p2, msg_p3, msg_b2, msg_b3, msg_l2;
try {
  const exp = Module.getGlobalExportByName.bind(Module);
  objc_getClass = new NativeFunction(exp('objc_getClass'), 'pointer', ['pointer']);
  sel_registerName = new NativeFunction(exp('sel_registerName'), 'pointer', ['pointer']);
  class_getInstanceMethod = new NativeFunction(exp('class_getInstanceMethod'),
      'pointer', ['pointer', 'pointer']);
  method_getImplementation = new NativeFunction(exp('method_getImplementation'),
      'pointer', ['pointer']);
  object_getClass = new NativeFunction(exp('object_getClass'), 'pointer', ['pointer']);
  class_getName = new NativeFunction(exp('class_getName'), 'pointer', ['pointer']);
  msg_p2 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
  msg_p3 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);
  msg_b2 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer']);
  msg_b3 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer', 'pointer']);
  msg_l2 = new NativeFunction(exp('objc_msgSend'), 'uint64', ['pointer', 'pointer']);
} catch (e) { initError = 'sense JS init failed: ' + e; }
const selCache = {};
function sel(n) {
  if (!(n in selCache)) selCache[n] = sel_registerName(Memory.allocUtf8String(n));
  return selCache[n];
}
function clsOf(name) {
  const c = objc_getClass(Memory.allocUtf8String(name));
  return c.isNull() ? null : c;
}
function responds(o, name) { return !!msg_b3(o, sel('respondsToSelector:'), sel(name)); }
function cfStrToJs(p) { return p.isNull() ? null : msg_p2(p, sel('UTF8String')).readCString(); }
function countOf(a) { return Number(msg_l2(a, sel('count'))); }
function atOf(a, i) { return msg_p3(a, sel('objectAtIndex:'), ptr(i)); }
const state = { attachedAt: Date.now(), layoutHits: 0, lastLayoutAt: 0,
                commitCycles: 0, layoutClass: null, events: [], hooks: [],
                layoutHooks: [], axServerTried: false,
                // Record hook failures separately from installed hooks that have seen no events.
                uiviewImp: null, hostingArmed: false, hostingClass: null,
                hostingHits: 0, renderHits: 0, renderInstalled: false,
                renderError: null };
function record(selector) {
  if (state.events.length < 200) state.events.push({ t: Date.now(), selector: selector });
}
// EXISTENCE-CHECKED instance-method hook: resolves the class AND
// class_getInstanceMethod before touching the IMP — never a forwarding stub.
function hookMethod(className, methodName) {
  const c = clsOf(className);
  if (c === null) return null;
  const m = class_getInstanceMethod(c, sel(methodName));
  if (m.isNull()) return null;
  return Interceptor.attach(method_getImplementation(m),
      { onEnter: function () { record(className + ' ' + methodName); } });
}
function armLayout() {
  // Hook the base implementation for UIKit layout and resolve SwiftUI’s own implementation
  // separately.
  const onLayout = function () { state.layoutHits++; state.lastLayoutAt = Date.now(); };
  const c = clsOf('UIView');
  if (c === null) return;
  const m = class_getInstanceMethod(c, sel('layoutSubviews'));
  if (m.isNull()) return;
  const imp = method_getImplementation(m);
  state.uiviewImp = imp;
  Interceptor.attach(imp, { onEnter: onLayout });
  state.layoutClass = 'UIView';
  state.layoutHooks.push('UIView layoutSubviews');
}
function hostingInstance() {
  // Find a LIVE view whose runtime class name contains UIHostingView —
  // the Swift-mangled generic the walk sees but objc_getClass cannot name.
  const win = keyWindow();
  if (win === null) return NULL;
  return findHosting(win, 0);
}
function findHosting(v, d) {
  if (v === null || v.isNull() || d > 12) return NULL;
  let cls = null;
  try { cls = class_getName(object_getClass(v)).readCString(); } catch (e) {}
  if (cls !== null && cls.indexOf('UIHostingView') !== -1) return v;
  let subs = null;
  try { subs = msg_p2(v, sel('subviews')); } catch (e) {}
  if (subs === null || subs.isNull()) return NULL;
  const n = Math.min(countOf(subs), 40);
  for (let i = 0; i < n; i++) {
    const hit = findHosting(atOf(subs, i), d + 1);
    if (!hit.isNull()) return hit;
  }
  return NULL;
}
function armHostingLayout() {
  // LAZY re-arm (the tree may not exist at attach; every status/ax poll
  // retries): resolve the hosting instance's RUNTIME class and hook the
  // layoutSubviews its dispatch actually targets — own override, or the
  // inherited UIView IMP (skipped when that one is already hooked, so a
  // pass is never double-counted).
  if (state.hostingArmed || initError !== null) return;
  const v = hostingInstance();
  if (v.isNull()) return;
  const m = class_getInstanceMethod(object_getClass(v), sel('layoutSubviews'));
  if (m.isNull()) return;
  const imp = method_getImplementation(m);
  if (state.uiviewImp !== null && imp.equals(state.uiviewImp)) {
    state.hostingArmed = true;  // dispatches to the already-hooked UIView IMP
    try { state.hostingClass = class_getName(object_getClass(v)).readCString(); } catch (e) {}
    return;
  }
  Interceptor.attach(imp, {
    onEnter: function () {
      state.layoutHits++; state.hostingHits++; state.lastLayoutAt = Date.now();
    },
  });
  state.hostingArmed = true;
  try { state.hostingClass = class_getName(object_getClass(v)).readCString(); } catch (e) {}
  state.layoutHooks.push((state.hostingClass || 'hosting') + ' layoutSubviews');
}
function armHandshake() {
  const matrix = [
    ['UIApplication', 'workspace:didCreateScene:withTransitionContext:completion:'],
    ['FBSSceneImpl', 'updater:didUpdateSettings:withDiff:transitionContext:completion:'],
    ['FBSScene', 'updater:didUpdateSettings:withDiff:transitionContext:completion:'],
    ['UIScene', 'scene:didUpdateWithDiff:transitionContext:completion:'],
    ['UIApplication', '_reportMainSceneUpdateFinished:'],
    ['_UISceneLifecycleMultiplexer', 'completeApplicationLaunchWithFBSScene:transitionContext:'],
    ['_UISceneLifecycleMultiplexer',
     '_evalTransitionToSettings:withDiff:transitionContext:completion:'],
  ];
  for (const pair of matrix) {
    const h = hookMethod(pair[0], pair[1]);
    if (h !== null) state.hooks.push(pair[0] + ' ' + pair[1]);
  }
}
function armRenderChannel() {
  // Use Core Animation transaction commits as the run-loop signal.
  try {
    const c = clsOf('CALayer');
    if (c === null) { state.renderError = 'no CALayer class'; return; }
    const m = class_getInstanceMethod(c, sel('layoutSublayers'));
    if (m.isNull()) { state.renderError = 'no layoutSublayers method'; return; }
    Interceptor.attach(method_getImplementation(m),
        { onEnter: function () { state.renderHits++; } });
    state.renderInstalled = true;
  } catch (e) {
    state.renderError = '' + e;
  }
}
function sceneWindows() {
  const uiapp = clsOf('UIApplication');
  if (uiapp === null) return [];
  const app = msg_p2(uiapp, sel('sharedApplication'));
  if (app.isNull()) return [];
  const all = msg_p2(msg_p2(app, sel('connectedScenes')), sel('allObjects'));
  if (all.isNull()) return [];
  const windows = [];
  for (let i = 0; i < countOf(all); i++) {
    const w = msg_p2(atOf(all, i), sel('windows'));
    if (w === null || w.isNull()) continue;
    for (let j = 0; j < countOf(w); j++) windows.push(atOf(w, j));
  }
  return windows;
}
function keyWindow() {
  const windows = sceneWindows();
  for (let i = 0; i < windows.length; i++) {
    if (responds(windows[i], 'isKeyWindow') && !!msg_b2(windows[i], sel('isKeyWindow')))
      return windows[i];
  }
  return windows.length ? windows[windows.length - 1] : null;
}
function chiselAx(win) {
  // chisel fa11y recipe (research §2.3): ask UIKit's own AX machinery —
  // non-perturbing, what VoiceOver would consume.
  const selAx = '_accessibilityElementsAndContainersDescendingFromViews:options:sorted:';
  if (!responds(win, selAx)) return null;
  const arr = msg_p2(clsOf('NSArray'), sel('array'));
  const views = msg_p3(arr, sel('arrayByAddingObject:'), win);
  const msgAx = new NativeFunction(Module.getGlobalExportByName('objc_msgSend'),
      'pointer', ['pointer', 'pointer', 'pointer', 'uint64', 'char']);
  return msgAx(win, sel(selAx), views, 0, 0);
}
function maybeStartAxServer() {
  // AX element data materializes lazily (per-process axserver) — the fa11y
  // fallback, probed as both class and sharedApplication receiver.
  const candidates = [];
  const uiapp = clsOf('UIApplication');
  if (uiapp !== null) {
    candidates.push(uiapp);
    const shared = msg_p2(uiapp, sel('sharedApplication'));
    if (!shared.isNull()) candidates.push(shared);
  }
  const uiview = clsOf('UIView');
  if (uiview !== null) candidates.push(uiview);
  for (const recv of candidates) {
    if (responds(recv, '_accessibilityStartServer')) {
      msg_p2(recv, sel('_accessibilityStartServer'));
      return true;
    }
  }
  return false;
}
try {
  if (initError === null) {
    armLayout(); armHandshake(); armRenderChannel();
  }
} catch (e) { initError = 'sense arm failed: ' + e; }
rpc.exports = {
  status: function () {
    if (initError !== null) return { error: initError };
    armHostingLayout();  // lazy re-arm: the tree may postdate the attach
    return { attachedAt: state.attachedAt, layoutClass: state.layoutClass,
             layoutHits: state.layoutHits, lastLayoutAt: state.lastLayoutAt,
             // commitCycles now counts CA render-tree passes (channel 2
             // replaced live — see armRenderChannel's platform note).
             commitCycles: state.renderHits, hooksArmed: state.hooks,
             layoutHooks: state.layoutHooks, hostingArmed: state.hostingArmed,
             hostingClass: state.hostingClass, hostingHits: state.hostingHits,
             renderInstalled: state.renderInstalled, renderError: state.renderError,
             handshake: state.events.slice() };
  },
  ax: function () {
    if (initError !== null) return { error: initError };
    armHostingLayout();
    const win = keyWindow();
    if (win === null) return { rows: 0 };
    let els = chiselAx(win);
    if ((els === null || els.isNull() || countOf(els) === 0) && !state.axServerTried) {
      state.axServerTried = maybeStartAxServer();
      els = chiselAx(win);
    }
    if (els === null || els.isNull()) return { rows: null };
    const labels = [];
    const n = countOf(els);
    for (let i = 0; i < Math.min(n, 12); i++) {
      labels.push(cfStrToJs(msg_p2(atOf(els, i), sel('accessibilityLabel'))));
    }
    return { rows: n, labels: labels };
  },
};
"""


def _safe_rows(bridge: Any) -> list[Element]:
    """Best-effort corroborator read; a failed read is an empty datum."""
    try:
        return list(bridge.elements())
    except Exception:  # noqa: BLE001 — the walk failing is itself triage facts
        return []


class AppSensor:
    """Collect guest signals through a bounded, recoverable Frida session."""

    def __init__(self, host: Any, ssh: Any, marker: str, *, bridge: Any) -> None:
        self._host = host
        self._ssh = ssh
        self.marker = marker
        self._bridge = bridge
        self._session: Any = None
        self._rpc: Any = None
        self._last_status: dict | None = None

    def _ensure(self) -> Any:
        if self._rpc is not None:
            return self._rpc
        try:
            session = self._host.attach(self.marker)
        except Exception:  # noqa: BLE001 — attach race: retry next sample
            return None
        self._session = session
        self._rpc = session.rpc(SENSE_JS)
        return self._rpc

    def sample(self, *, frontmost: str | None) -> RenderSample:
        line = _ps_hit(self._ssh, self.marker)
        pid = line.split()[0] if line else ""
        status: dict | None = None
        ax_rows: int | None = None
        rpc = self._ensure()
        if rpc is not None:
            try:
                status = rpc.call("status")
                if "error" in status:
                    status = None
                else:
                    self._last_status = status
                ax = rpc.call("ax")
                ax_rows = None if "error" in ax else ax.get("rows")
            except Exception:  # noqa: BLE001 — readings degrade, never crash
                self._rpc = None
                if self._session is not None:
                    with contextlib.suppress(Exception):
                        self._session.close()
                    self._session = None
        rows = _safe_rows(self._bridge)
        handshake = tuple(str(ev.get("selector")) for ev in (status or {}).get("handshake", []))
        return RenderSample(
            pid=pid,
            layout_hits=(status or {}).get("layoutHits"),
            commit_cycles=(status or {}).get("commitCycles"),
            ax_rows=ax_rows,
            walk_rows=len(rows),
            walk_hollow=hollow_shell(rows),
            frontmost=frontmost,
            handshake=handshake,
        )

    def last_status(self) -> dict | None:
        return self._last_status


SB_EVENTS_JS = r"""
'use strict';
// Track SpringBoard launch events through selectors that resolve to real implementations.
let initError = null;
let objc_getClass, sel_registerName, class_getInstanceMethod, method_getImplementation;
try {
  const exp = Module.getGlobalExportByName.bind(Module);
  objc_getClass = new NativeFunction(exp('objc_getClass'), 'pointer', ['pointer']);
  sel_registerName = new NativeFunction(exp('sel_registerName'), 'pointer', ['pointer']);
  class_getInstanceMethod = new NativeFunction(exp('class_getInstanceMethod'),
      'pointer', ['pointer', 'pointer']);
  method_getImplementation = new NativeFunction(exp('method_getImplementation'),
      'pointer', ['pointer']);
} catch (e) { initError = 'sb events init failed: ' + e; }
const events = [];
function sel(n) { return sel_registerName(Memory.allocUtf8String(n)); }
function hook(className, methodName) {
  const c = objc_getClass(Memory.allocUtf8String(className));
  if (c.isNull()) return;
  const m = class_getInstanceMethod(c, sel(methodName));
  if (m.isNull()) return;
  Interceptor.attach(method_getImplementation(m), {
    onEnter: function () {
      if (events.length < 300)
        events.push({ t: Date.now(), selector: className + ' ' + methodName });
    },
  });
}
if (initError === null) {
  hook('SBMainWorkspace', 'process:stateDidChangeFromState:toState:');
  hook('SBApplication', '_noteProcess:didChangeToState:');
}
rpc.exports = { events: function () { return events.slice(); } };
"""


def alert_rows_from_windows(
    windows: Sequence[tuple[str | None, list[Element]]],
) -> tuple[list[Element] | None, list[Element]]:
    """(rows, actions) of a presented setup alert; (None, []) = clean."""
    for window, rows in windows:
        if window != "SBAlertItemWindow" or not rows:
            continue
        actions = [r for r in rows if r.cls == "_UIAlertControllerActionView"]
        if actions or not rows[0].hidden:
            return rows, actions
    return None, []


class SbSession:
    """One persistent SpringBoard attach: alert rows without a
    per-call attach, plus the SB launch-event ring (the timeout dump's
    'SB event tail'). Created lazily; close() at drive end."""

    def __init__(self, host: Any) -> None:
        self._host = host
        self._session: Any = None

    def _ensure(self) -> Any:
        if self._session is not None:
            return self._session
        self._session = self._host.attach("SpringBoard")
        return self._session

    def _call(self, export: str, js: str = ELEMENTS_JS) -> Any:
        """One RPC over the persistent session, re-attaching ONCE if the session
        died — the alert channel is best-effort, but a stale attach should not
        fail it on every call (the recurring `drive-alert.ERROR.txt`)."""
        try:
            return self._ensure().rpc(js).call(export)
        except Exception:  # noqa: BLE001 — drop the dead session and retry fresh
            with contextlib.suppress(Exception):
                self._session.close()
            self._session = None
            return self._ensure().rpc(js).call(export)

    def windows(self, process: str = "SpringBoard") -> list[tuple[str | None, list[Element]]]:
        """ElementBridge.windows()-shaped read over the PERSISTENT session —
        the drive's alert channel (no per-call attach). The session IS
        SpringBoard; any other process is a caller bug."""
        if process != "SpringBoard":
            raise SenseError(
                f"the SB session cannot read windows of {process!r}",
                diagnosis="The sensing layer's persistent session is attached to "
                "SpringBoard only; use ElementBridge for other processes.",
            )
        payload = self._call("allwindows")
        return [
            (
                window.get("window"),
                [_element(row) for row in window.get("elements") or [] if row.get("frame")],
            )
            for window in payload.get("windows") or []
        ]

    def alert_rows(self) -> tuple[list[Element] | None, list[Element]]:
        return alert_rows_from_windows(self.windows())

    def events(self) -> list[dict]:
        try:
            return list(self._call("events", SB_EVENTS_JS))
        except Exception:  # noqa: BLE001 — the tail is evidence, never a gate
            return []

    def close(self) -> None:
        if self._session is not None:
            with contextlib.suppress(Exception):  # teardown never masks results
                self._session.close()
            self._session = None


STREAM_JS = r"""
'use strict';
// Long-lived guest sensor: the same signals SENSE_JS COUNTS, but PUSHED as
// send() deltas so the host keeps a mirror instead of polling. The host
// reconciles from the polling provider when the mirror goes stale, so a
// dropped send() costs one read — never a wrong answer.
let initError = null;
let objc_getClass, sel_registerName, class_getInstanceMethod, method_getImplementation;
let object_getClass, class_getName, msg_p2, msg_p3, msg_b2, msg_b3, msg_l2;
try {
  const exp = Module.getGlobalExportByName.bind(Module);
  objc_getClass = new NativeFunction(exp('objc_getClass'), 'pointer', ['pointer']);
  sel_registerName = new NativeFunction(exp('sel_registerName'), 'pointer', ['pointer']);
  class_getInstanceMethod = new NativeFunction(exp('class_getInstanceMethod'),
      'pointer', ['pointer', 'pointer']);
  method_getImplementation = new NativeFunction(exp('method_getImplementation'),
      'pointer', ['pointer']);
  object_getClass = new NativeFunction(exp('object_getClass'), 'pointer', ['pointer']);
  class_getName = new NativeFunction(exp('class_getName'), 'pointer', ['pointer']);
  msg_p2 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
  msg_p3 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);
  msg_b2 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer']);
  msg_b3 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer', 'pointer']);
  msg_l2 = new NativeFunction(exp('objc_msgSend'), 'uint64', ['pointer', 'pointer']);
} catch (e) { initError = 'stream JS init failed: ' + e; }
const selCache = {};
function sel(n) {
  if (!(n in selCache)) selCache[n] = sel_registerName(Memory.allocUtf8String(n));
  return selCache[n];
}
function clsOf(name) {
  const c = objc_getClass(Memory.allocUtf8String(name));
  return c.isNull() ? null : c;
}
function responds(o, name) { return !!msg_b3(o, sel('respondsToSelector:'), sel(name)); }
function cfStrToJs(p) { return p.isNull() ? null : msg_p2(p, sel('UTF8String')).readCString(); }
function countOf(a) { return Number(msg_l2(a, sel('count'))); }
function atOf(a, i) { return msg_p3(a, sel('objectAtIndex:'), ptr(i)); }
function emit(ev) { if (initError === null) { try { send(ev); } catch (e) {} } }
const state = { attachedAt: Date.now(), layoutHits: 0, commitCycles: 0,
                lastLayoutSent: 0, active: false, treeReady: false };
function sceneWindows() {
  const uiapp = clsOf('UIApplication');
  if (uiapp === null) return [];
  const app = msg_p2(uiapp, sel('sharedApplication'));
  if (app.isNull()) return [];
  const all = msg_p2(msg_p2(app, sel('connectedScenes')), sel('allObjects'));
  if (all.isNull()) return [];
  const windows = [];
  for (let i = 0; i < countOf(all); i++) {
    const w = msg_p2(atOf(all, i), sel('windows'));
    if (w === null || w.isNull()) continue;
    for (let j = 0; j < countOf(w); j++) windows.push(atOf(w, j));
  }
  return windows;
}
function keyWindow() {
  const windows = sceneWindows();
  for (let i = 0; i < windows.length; i++) {
    if (responds(windows[i], 'isKeyWindow') && !!msg_b2(windows[i], sel('isKeyWindow')))
      return windows[i];
  }
  return windows.length ? windows[windows.length - 1] : null;
}
// --- accessibility readiness -------------------------------------------------
// Reuse the ELEMENTS_JS seam (the one that actually sees SwiftUI labels), NOT
// the chisel recipe: the chisel returns nil for the SwiftUI tree
// (live-confirmed), while the UIAccessibilityContainer walk
// (`accessibilityElements` / `accessibilityElementCount`) exposes it. The
// automation flag must be on for the tree to materialise at all.
let axEnabled = false;
function enableAppAccessibility() {
  if (axEnabled) return;
  axEnabled = true;
  try {
    const lib = Module.load('/usr/lib/libAccessibility.dylib');
    const names = ['_AXSApplicationAccessibilitySetEnabled', '_AXSSetAutomationEnabled',
                   '_AXSSetAccessibilityEnabled'];
    for (let i = 0; i < names.length; i++) {
      try {
        const p = lib.getExportByName(names[i]);
        if (p) new NativeFunction(p, 'void', ['int'])(1);
      } catch (e) {}
    }
  } catch (e) {}
}
function labelOf(v) {
  try {
    const a = msg_p2(v, sel('accessibilityLabel'));
    if (!a.isNull()) { const s = cfStrToJs(a); if (s !== null && s.length > 0) return s; }
  } catch (e) {}
  try {
    if (responds(v, 'text')) {
      const s = cfStrToJs(msg_p2(v, sel('text')));
      if (s !== null && s.length > 0) return s;
    }
  } catch (e) {}
  try {
    if (responds(v, 'placeholder')) {
      const s = cfStrToJs(msg_p2(v, sel('placeholder')));
      if (s !== null && s.length > 0) return s;
    }
  } catch (e) {}
  return null;
}
function hiddenOf(v) { try { return !!msg_b2(v, sel('isHidden')); } catch (e) { return false; } }
function axChildrenOf(v) {
  try {
    if (responds(v, 'accessibilityElementsHidden')
        && msg_b2(v, sel('accessibilityElementsHidden'))) return null;
  } catch (e) {}
  try {
    if (responds(v, 'accessibilityElements')) {
      const els = msg_p2(v, sel('accessibilityElements'));
      if (els && !els.isNull()) {
        const n = countOf(els);
        if (n > 0) { const a = []; for (let i = 0; i < n; i++) a.push(atOf(els, i)); return a; }
      }
    }
  } catch (e) {}
  try {
    if (responds(v, 'accessibilityElementCount')) {
      const n = Number(msg_l2(v, sel('accessibilityElementCount')));
      if (n > 0 && n < 100000) {
        const a = [];
        for (let i = 0; i < n; i++) a.push(msg_p3(v, sel('accessibilityElementAtIndex:'), ptr(i)));
        return a;
      }
    }
  } catch (e) {}
  return null;
}
// Count labelled, visible nodes in the key window — the readiness unit. Bounded
// so a pathological tree never wedges the sensor.
function countLabels() {
  const win = keyWindow();
  if (win === null) return 0;
  let labelled = 0;
  const stack = [win];
  let guard = 0;
  while (stack.length && guard < 4000) {
    guard++;
    const v = stack.pop();
    if (v === null || v.isNull()) continue;
    if (labelOf(v) !== null && !hiddenOf(v)) labelled++;
    const axels = axChildrenOf(v);
    if (axels !== null) { for (let i = 0; i < axels.length; i++) stack.push(axels[i]); continue; }
    let subs = null;
    try { subs = msg_p2(v, sel('subviews')); } catch (e) {}
    if (subs && !subs.isNull()) {
      const n = Math.min(countOf(subs), 80);
      for (let i = 0; i < n; i++) stack.push(atOf(subs, i));
    }
  }
  return labelled;
}
// Readiness: no iOS notification says "the tree is complete", so compose it —
// the accessibility tree carries a label. Probed on a timer (never inside a
// layout hook, which would be re-entrant) as a LEVEL: emit only on the
// ready<->not-ready TRANSITION, so the host always knows the current state —
// including when a navigation drops it back to hollow.
function checkTreeState() {
  if (initError !== null) return;
  enableAppAccessibility();
  const labels = countLabels();
  const ready = labels > 0;
  if (ready !== state.treeReady) {
    state.treeReady = ready;
    if (ready) state.active = true;
    emit({ type: 'tree_ready', t: Date.now(), labels: labels, ready: ready });
  }
}
function maybeSendLayout() {
  const now = Date.now();
  if (now - state.lastLayoutSent < 100) return;  // coalesce: layout fires ~1000s/s
  state.lastLayoutSent = now;
  emit({ type: 'layout', t: now, layoutHits: state.layoutHits, commitCycles: state.commitCycles });
}
function armLayout() {
  const c = clsOf('UIView');
  if (c === null) return;
  const m = class_getInstanceMethod(c, sel('layoutSubviews'));
  if (m.isNull()) return;
  Interceptor.attach(method_getImplementation(m), {
    onEnter: function () { state.layoutHits++; maybeSendLayout(); },
  });
}
function armRender() {
  const c = clsOf('CALayer');
  if (c === null) return;
  const m = class_getInstanceMethod(c, sel('layoutSublayers'));
  if (m.isNull()) return;
  Interceptor.attach(method_getImplementation(m), {
    onEnter: function () { state.commitCycles++; },
  });
}
function armLifecycle() {
  // Scene-update completion ≈ the app became active. EXISTENCE-CHECKED before
  // attach (the forwarding-stub rule).
  const pairs = [
    ['UIApplication', '_reportMainSceneUpdateFinished:'],
    ['_UISceneLifecycleMultiplexer',
     'completeApplicationLaunchWithFBSScene:transitionContext:'],
  ];
  for (const pair of pairs) {
    const c = clsOf(pair[0]);
    if (c === null) continue;
    const m = class_getInstanceMethod(c, sel(pair[1]));
    if (m.isNull()) continue;
    Interceptor.attach(method_getImplementation(m), {
      onEnter: function () {
        if (!state.active) {
          state.active = true;
          emit({ type: 'lifecycle', t: Date.now(), active: true });
        }
      },
    });
  }
}
if (initError === null) {
  armLayout(); armRender(); armLifecycle();
  setInterval(checkTreeState, 200);
}
rpc.exports = {
  status: function () {
    if (initError !== null) return { error: initError };
    return { attachedAt: state.attachedAt, layoutHits: state.layoutHits,
             commitCycles: state.commitCycles, active: state.active,
             treeReady: state.treeReady };
  },
  probe: function () {
    if (initError !== null) return { error: initError };
    checkTreeState();
    return { treeReady: state.treeReady };
  },
};
"""


LOCK_JS = r"""
'use strict';
// Push lock/blank state from SpringBoard: notify_get_state on a guest-side
// timer, send() only on change (a genuine push — the host never asks). The
// host reconciles with `notifyutil -g` when the mirror is stale, so lock is
// never worse than the polling probe if this never fires.
let initError = null;
let check, get;
try {
  const exp = Module.getGlobalExportByName.bind(Module);
  check = new NativeFunction(exp('notify_register_check'), 'uint32', ['pointer', 'pointer']);
  get = new NativeFunction(exp('notify_get_state'), 'uint32', ['int', 'pointer']);
} catch (e) { initError = 'lock JS init failed: ' + e; }
function tokenOf(name) {
  try {
    const out = Memory.alloc(4);
    if (check(Memory.allocUtf8String(name), out) !== 0) return null;
    return out.readInt();
  } catch (e) { return null; }
}
const lockToken = (initError === null) ? tokenOf('com.apple.springboard.lockstate') : null;
const blankToken = (initError === null) ? tokenOf('com.apple.springboard.hasBlankedScreen') : null;
function readState(token) {
  if (token === null) return null;
  try {
    const buf = Memory.alloc(8);
    if (get(token, buf) !== 0) return null;
    return Number(buf.readU64());
  } catch (e) { return null; }
}
let last = -1;
function tick() {
  if (initError !== null) return;
  const lock = readState(lockToken);
  const blank = readState(blankToken);
  if (lock === null && blank === null) return;  // unknown is never a guess
  const locked = (lock === 1 || blank === 1) ? 1 : 0;
  if (locked !== last) {
    last = locked;
    try { send({ type: 'lock', t: Date.now(), state: locked }); } catch (e) {}
  }
}
if (initError === null) setInterval(tick, 250);
"""


class StreamingSensor:
    """One process's push stream: load a JS sensor, route its send()s to a sink.

    ``start()`` reports what happened, so the caller can tell "the process is
    not up yet" (retry) from "the mechanism is broken" (fall back):

    - ``STARTED``   — attached and streaming.
    - ``NO_ATTACH`` — the process was not found; retry later (pre-launch).
    - ``NO_STREAM`` — attached but the script would not load; a real failure.
    """

    STARTED = "started"
    NO_ATTACH = "no-attach"
    NO_STREAM = "no-stream"

    def __init__(
        self,
        host: Any,
        process: str,
        js: str,
        *,
        on_event: Callable[[dict], None],
    ) -> None:
        self._host = host
        self._process = process
        self._js = js
        self._on_event = on_event
        self._session: Any = None
        self._handle: Any = None

    @property
    def started(self) -> bool:
        return self._handle is not None

    def start(self) -> str:
        if self._handle is not None:
            return self.STARTED
        try:
            session = self._host.attach(self._process)
        except Exception:  # noqa: BLE001 — pre-launch: the process is not up yet
            return self.NO_ATTACH
        self._session = session
        with contextlib.suppress(Exception):  # detach is a bonus; liveness reconciles
            session.on_detached(self._on_detached)
        try:
            self._handle = session.stream(self._js, self._emit)
        except Exception:  # noqa: BLE001 — attached but the script would not load
            self._close_session()
            return self.NO_STREAM
        return self.STARTED

    def _emit(self, payload: Any) -> None:
        if isinstance(payload, dict):
            self._on_event(payload)

    def _on_detached(self, reason: str) -> None:
        self._on_event({"type": "detached", "reason": reason, "t": 0})

    def _close_session(self) -> None:
        if self._session is not None:
            with contextlib.suppress(Exception):
                self._session.close()
            self._session = None

    def close(self) -> None:
        if self._handle is not None:
            with contextlib.suppress(Exception):
                self._handle.close()
            self._handle = None
        self._close_session()


# A stream snapshot is trusted only while its newest event is within this many
# seconds; older triggers a reconcile read (a stale mirror answers by asking).
STREAM_FRESHNESS = 2.0


class StreamingGuestState:
    """Push-first guest state: a mirror folded from guest send()s, reconciled by
    polling when stale, with polling as the fallback.

    ``mode`` is "stream" (a fallback is recorded loudly) or "auto" (quietly); a
    wedge never aborts — the drive's own gates stay authoritative.
    """

    def __init__(
        self,
        host: Any,
        ssh: Any,
        marker: str,
        *,
        bundle_id: str | None = None,
        bridge: Any = None,
        mode: str = "auto",
        event_sink: Callable[[GuestEvent], None] | None = None,
        freshness: float = STREAM_FRESHNESS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._freshness = freshness
        self._event_sink = event_sink
        self._mode = mode
        self._bundle_id = bundle_id
        self._poll = PollingGuestState(
            host, ssh, marker, bundle_id=bundle_id, bridge=bridge, clock=clock
        )
        self._lock = threading.Lock()
        self._mirror: dict[str, dict] = {}
        self._events: list[GuestEvent] = []
        self._updated = 0.0
        self._fallback_reason: str | None = None
        self._last_pid = ""
        self.source = "stream"
        self._app = StreamingSensor(host, marker, STREAM_JS, on_event=self._ingest)
        self._springboard = StreamingSensor(host, "SpringBoard", LOCK_JS, on_event=self._ingest)
        self._app_started = False
        # The drive builds this layer BEFORE the app launches, so an eager app
        # attach legitimately finds no process (NO_ATTACH) and is retried on the
        # first read after launch; a script that will not load is a real failure.
        self._start_app()
        # SpringBoard is always up; the lock stream is a bonus, never fatal.
        if self._fallback_reason is None:
            self._springboard.start()

    def _start_app(self) -> None:
        if self._app_started or self._fallback_reason is not None:
            return
        status = self._app.start()
        if status == StreamingSensor.STARTED:
            self._app_started = True
        elif status == StreamingSensor.NO_STREAM:
            self._fallback("the app sensor could not load its stream script")

    def _fallback(self, reason: str) -> None:
        self._fallback_reason = reason
        self.source = f"poll (stream fell back: {reason})"
        self._app.close()
        self._springboard.close()

    def _ingest(self, payload: dict) -> None:
        kind = str(payload.get("type") or "")
        if not kind:
            return
        now = self._clock()
        event = GuestEvent(
            kind=kind,
            t_guest=float(payload.get("t") or 0.0),
            t_host=now,
            data=payload,
        )
        with self._lock:
            self._mirror[kind] = payload
            self._updated = now
            self._events.append(event)
        if self._event_sink is not None:
            with contextlib.suppress(Exception):  # evidence must never break the stream
                self._event_sink(event)

    def snapshot(self) -> GuestSnapshot:
        # Retry the app attach here: the drive's first read happens after launch.
        self._start_app()
        if self._fallback_reason is not None:
            return self._poll.snapshot()
        now = self._clock()
        with self._lock:
            updated = self._updated
            mirror = dict(self._mirror)
        if updated == 0.0 or (now - updated) > self._freshness:
            return self._reconcile(now)
        detached = mirror.get("detached")
        lock_ev = mirror.get("lock")
        ready_ev = mirror.get("tree_ready")
        life_ev = mirror.get("lifecycle")
        locked: bool | None = None
        if lock_ev is not None:
            state = lock_ev.get("state")
            locked = True if state == 1 else (False if state == 0 else None)
        labels = int(ready_ev.get("labels") or 0) if ready_ev else None
        ready = bool(ready_ev and ready_ev.get("ready"))
        active = ready or bool(life_ev and life_ev.get("active"))
        return GuestSnapshot(
            source=self.source,
            alive=detached is None,
            pid=self._last_pid,
            lock_state=locked,
            foreground=None,
            active=active,
            tree_labels=labels,
            tree_ready=ready,
            updated_at=updated,
        )

    def _reconcile(self, now: float) -> GuestSnapshot:
        snap = self._poll.snapshot()
        self._last_pid = snap.pid
        # A reconcile does not change the source story — the run is still on the
        # stream; this read just freshened a stale field.
        return replace(snap, source=self.source, updated_at=now)

    def wait_for(
        self,
        pred: Callable[[GuestSnapshot], bool],
        *,
        budget: float,
        poll: float = 0.25,
    ) -> GuestSnapshot:
        deadline = self._clock() + budget
        while True:
            snap = self.snapshot()
            if pred(snap):
                return snap
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise SenseTimeout(
                    f"condition not met within {budget:g}s (guest-state stream)",
                    diagnosis=(
                        f"waited {budget:g}s on the guest-state stream; the condition "
                        "never held. The event timeline is at "
                        "evidence/sensing/events.jsonl."
                    ),
                    history=self.events(),
                )
            time.sleep(min(poll, remaining))

    def events(self) -> list[GuestEvent]:
        with self._lock:
            return list(self._events)

    def lock_probe(self) -> Callable[[], bool | None]:
        poll_probe = self._poll.lock_probe()

        def _probe() -> bool | None:
            if self._fallback_reason is not None:
                return poll_probe()
            with self._lock:
                lock_ev = self._mirror.get("lock")
                updated = self._updated
            if lock_ev is not None and (self._clock() - updated) <= self._freshness:
                state = lock_ev.get("state")
                if state == 1:
                    return True
                if state == 0:
                    return False
            return poll_probe()

        return _probe

    def close(self) -> None:
        self._app.close()
        self._springboard.close()


class SenseLayer:
    """The drive's single sensing handle: owns the SB session and one
    AppSensor per marker. Constructed from the run's frida host; close() at
    drive end. A frontmost transport failure raises SenseError (abort)."""

    def __init__(
        self,
        host: Any,
        ssh: Any,
        *,
        bridge: Any | None = None,
        mode: str = "poll",
        marker: str = "",
        bundle_id: str | None = None,
        event_sink: Callable[[GuestEvent], None] | None = None,
    ) -> None:
        self._host = host
        self._ssh = ssh
        # The default bridge shares SSH for session recovery and detaches on close.
        self._owns_bridge = bridge is None
        self._bridge = bridge if bridge is not None else ElementBridge(host, ssh=ssh)
        self._sb = SbSession(host)
        self._app: AppSensor | None = None
        self._guest_state: GuestState = self._build_guest_state(mode, marker, bundle_id, event_sink)

    def _build_guest_state(
        self,
        mode: str,
        marker: str,
        bundle_id: str | None,
        event_sink: Callable[[GuestEvent], None] | None,
    ) -> GuestState:
        if mode in ("stream", "auto"):
            return StreamingGuestState(
                self._host,
                self._ssh,
                marker,
                bundle_id=bundle_id,
                bridge=self._bridge,
                mode=mode,
                event_sink=event_sink,
            )
        return PollingGuestState(
            self._host, self._ssh, marker, bundle_id=bundle_id, bridge=self._bridge
        )

    @property
    def bridge(self) -> Any:
        return self._bridge

    @property
    def guest_state(self) -> GuestState:
        return self._guest_state

    def alert_rows(self) -> tuple[list[Element] | None, list[Element]]:
        return self._sb.alert_rows()

    def windows(self, process: str = "SpringBoard") -> list[tuple[str | None, list[Element]]]:
        """The alert channel source: ElementBridge.windows()-compatible, over
        the persistent SB session (drive.alert_action_rows consumes this)."""
        return self._sb.windows(process)

    def sb_events(self) -> list[dict]:
        return self._sb.events()

    def last_status(self) -> dict | None:
        return self._app.last_status() if self._app is not None else None

    def render_sample(self, marker: str) -> RenderSample:
        try:
            app = self._host.frontmost()
        except FridaError as exc:
            raise SenseError(str(exc), diagnosis=exc.diagnosis) from exc
        frontmost = str(app.identifier) if app is not None else None
        if self._app is None or self._app.marker != marker:
            self._app = AppSensor(self._host, self._ssh, marker, bridge=self._bridge)
        return self._app.sample(frontmost=frontmost)

    def close(self) -> None:
        with contextlib.suppress(Exception):  # teardown never masks results
            self._guest_state.close()
        self._sb.close()
        if self._owns_bridge:
            # detach the default bridge's persistent element-read sessions
            with contextlib.suppress(Exception):
                self._bridge.close()
