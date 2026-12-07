"""Collect bounded Frida signals for drive diagnostics."""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from dokimos.env.elements import ELEMENTS_JS, Element, ElementBridge, _element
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


class SenseLayer:
    """The drive's single sensing handle: owns the SB session and one
    AppSensor per marker. Constructed from the run's frida host; close() at
    drive end. A frontmost transport failure raises SenseError (abort)."""

    def __init__(self, host: Any, ssh: Any, *, bridge: Any | None = None) -> None:
        self._host = host
        self._ssh = ssh
        # The default bridge shares SSH for session recovery and detaches on close.
        self._owns_bridge = bridge is None
        self._bridge = bridge if bridge is not None else ElementBridge(host, ssh=ssh)
        self._sb = SbSession(host)
        self._app: AppSensor | None = None

    @property
    def bridge(self) -> Any:
        return self._bridge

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
        self._sb.close()
        if self._owns_bridge:
            # detach the default bridge's persistent element-read sessions
            with contextlib.suppress(Exception):
                self._bridge.close()
