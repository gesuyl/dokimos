"""Read and interact with guest accessibility elements through Frida."""

from __future__ import annotations

import re
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from dokimos.env.frida import FridaError

ELEMENTS_JS = r"""
'use strict';
// Walk UIKit through NativeFunction calls and prefer accessibility labels.
let initError = null;
let objc_getClass, sel_registerName, object_getClass, class_getName;
let msg_p2, msg_p3, msg_b2, msg_b3, msg_l2, msg_v3, msgMain4, msgArg;
let NSStringCls;
const selCache = {};
function sel(n) {
  if (!(n in selCache)) selCache[n] = sel_registerName(Memory.allocUtf8String(n));
  return selCache[n];
}
function nsStr(s) {
  return msg_p3(NSStringCls, sel('stringWithUTF8String:'), Memory.allocUtf8String(s));
}
function cfStrToJs(p) { return (p.isNull()) ? null : msg_p2(p, sel('UTF8String')).readCString(); }
try {
  const exp = Module.getGlobalExportByName.bind(Module);
  objc_getClass = new NativeFunction(exp('objc_getClass'), 'pointer', ['pointer']);
  sel_registerName = new NativeFunction(exp('sel_registerName'), 'pointer', ['pointer']);
  object_getClass = new NativeFunction(exp('object_getClass'), 'pointer', ['pointer']);
  class_getName = new NativeFunction(exp('class_getName'), 'pointer', ['pointer']);
  msg_p2 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
  msg_p3 = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);
  msg_b2 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer']);
  msg_b3 = new NativeFunction(exp('objc_msgSend'), 'char', ['pointer', 'pointer', 'pointer']);
  msg_l2 = new NativeFunction(exp('objc_msgSend'), 'uint64', ['pointer', 'pointer']);
  msg_v3 = new NativeFunction(exp('objc_msgSend'), 'void', ['pointer', 'pointer', 'pointer']);
  // (obj, sel, withObject, wait) — the main-thread hop for UIKit mutations
  msgMain4 = new NativeFunction(exp('objc_msgSend'), 'void',
      ['pointer', 'pointer', 'pointer', 'pointer', 'char']);
  // (inv, sel, argPtr, index) — setArgument:atIndex: for the NSInvocation hop
  msgArg = new NativeFunction(exp('objc_msgSend'), 'void',
      ['pointer', 'pointer', 'pointer', 'uint']);
  NSStringCls = objc_getClass(Memory.allocUtf8String('NSString'));
} catch (e) { initError = 'elements JS init failed: ' + e; }
function responds(o, name) { return !!msg_b3(o, sel('respondsToSelector:'), sel(name)); }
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
// CGRect never crosses the script ABI: valueForKey:@"frame" boxes it into an
// NSValue and getValue: copies the struct into a raw buffer.
function frameOf(v) {
  try {
    const nv = msg_p3(v, sel('valueForKey:'), nsStr('frame'));
    if (nv.isNull()) return null;
    const buf = Memory.alloc(32);
    msg_v3(nv, sel('getValue:'), buf);
    return { x: buf.readDouble(), y: buf.add(8).readDouble(),
             w: buf.add(16).readDouble(), h: buf.add(24).readDouble() };
  } catch (e) { return null; }
}
function countOf(a) { return Number(msg_l2(a, sel('count'))); }
function atOf(a, i) { return msg_p3(a, sel('objectAtIndex:'), ptr(i)); }
function windowsOfScene(scene) {
  let w = null;
  try { w = msg_p2(scene, sel('windows')); } catch (e) {}
  if (w && !w.isNull() && countOf(w) > 0) return w;
  const d = msg_p2(scene, sel('delegate'));
  if (!d.isNull()) {
    const one = msg_p2(d, sel('window'));
    if (!one.isNull()) {
      const arr = msg_p2(objc_getClass(Memory.allocUtf8String('NSArray')), sel('array'));
      return msg_p3(arr, sel('arrayByAddingObject:'), one);
    }
  }
  return null;
}
function sceneWindows() {
  const uiapp = objc_getClass(Memory.allocUtf8String('UIApplication'));
  const app = msg_p2(uiapp, sel('sharedApplication'));
  if (app.isNull()) return [];
  const all = msg_p2(msg_p2(app, sel('connectedScenes')), sel('allObjects'));
  if (all.isNull()) return [];
  const n = countOf(all);
  const windows = [];
  for (let i = 0; i < n; i++) {
    const w = windowsOfScene(atOf(all, i));
    if (w === null) continue;
    const c = countOf(w);
    for (let j = 0; j < c; j++) windows.push(atOf(w, j));
  }
  return windows;
}
let pixScale = 3; // refreshed per export call from UIScreen.scale
function screenScale() {
  try {
    const s = msg_p2(objc_getClass(Memory.allocUtf8String('UIScreen')), sel('mainScreen'));
    if (s.isNull()) return 3;
    const sc = new NativeFunction(Module.getGlobalExportByName('objc_msgSend'),
        'double', ['pointer', 'pointer']);
    return sc(s, sel('scale'));
  } catch (e) { return 3; }
}
// Accumulate origins in points, account for scroll offsets, and convert to guest pixels for
// input.
function contentOffsetOf(v, cls) {
  if (cls === null) return null;
  if (cls.indexOf('ScrollView') === -1 && cls.indexOf('CollectionView') === -1
      && cls.indexOf('TableView') === -1) return null;
  try {
    const co = msg_p3(v, sel('valueForKey:'), nsStr('contentOffset'));
    if (co.isNull()) return null;
    const buf = Memory.alloc(16);
    msg_v3(co, sel('getValue:'), buf);
    return { x: buf.readDouble(), y: buf.add(8).readDouble() };
  } catch (e) { return null; }
}
function walk(v, d, ax, ay, out, budget) {
  if (!v || v.isNull() || d > 22 || out.length >= budget) return;
  const cls = (function () {
    try { return class_getName(object_getClass(v)).readCString(); } catch (e) { return null; }
  })();
  const f = frameOf(v);
  let abs = null;
  if (f !== null) abs = { x: (ax + f.x) * pixScale, y: (ay + f.y) * pixScale,
                          w: f.w * pixScale, h: f.h * pixScale };
  out.push({
    label: labelOf(v),
    cls: cls,
    hidden: (function () {
      try { return !!msg_b2(v, sel('isHidden')); } catch (e) { return false; }
    })(),
    depth: d,
    frame: abs,
    ptr: v.toString(),
  });
  let subs = null;
  try { subs = msg_p2(v, sel('subviews')); } catch (e) {}
  if (!subs || subs.isNull()) return;
  const n = Math.min(countOf(subs), 80);
  const co = contentOffsetOf(v, cls);
  const nx = (f === null ? ax : ax + f.x) - (co === null ? 0 : co.x);
  const ny = (f === null ? ay : ay + f.y) - (co === null ? 0 : co.y);
  for (let i = 0; i < n; i++) walk(atOf(subs, i), d + 1, nx, ny, out, budget);
}
rpc.exports = {
  elements: function () {
    if (initError !== null) return { error: initError };
    pixScale = screenScale();
    const out = [];
    const windows = sceneWindows();
    let win = null;
    for (let i = 0; i < windows.length && win === null; i++) {
      if (responds(windows[i], 'isKeyWindow')
          && !!msg_b2(windows[i], sel('isKeyWindow'))) win = windows[i];
    }
    if (win === null && windows.length > 0) win = windows[windows.length - 1];
    if (win === null) return { window: null, elements: out };
    walk(win, 0, 0, 0, out, 200);
    let cls = null;
    try { cls = class_getName(object_getClass(win)).readCString(); } catch (e) {}
    return { window: cls, elements: out };
  },
  allwindows: function () {
    if (initError !== null) return { error: initError };
    pixScale = screenScale();
    const out = [];
    const windows = sceneWindows();
    for (let k = 0; k < windows.length; k++) {
      const rows = [];
      walk(windows[k], 0, 0, 0, rows, 200);
      let cls = null;
      try { cls = class_getName(object_getClass(windows[k])).readCString(); } catch (e) {}
      out.push({ window: cls, elements: rows });
    }
    return { scale: pixScale, windows: out };
  },
  // Run focus and insertText: calls on UIKit’s main thread.
  focusInsert: function (ptrHex, text) {
    if (initError !== null) return { error: initError };
    const o = ptr(ptrHex);
    const wasFirst = !!msg_b2(o, sel('isFirstResponder'));
    msgMain4(o, sel('performSelectorOnMainThread:withObject:waitUntilDone:'),
        sel('becomeFirstResponder'), NULL, 1);
    msgMain4(o, sel('performSelectorOnMainThread:withObject:waitUntilDone:'),
        sel('insertText:'), nsStr(text), 1);
    return {
      wasFirst: wasFirst,
      first: !!msg_b2(o, sel('isFirstResponder')),
      text: cfStrToJs(msg_p2(o, sel('text'))),
    };
  },
  resignFirst: function (ptrHex) {
    if (initError !== null) return { error: initError };
    msgMain4(ptr(ptrHex), sel('performSelectorOnMainThread:withObject:waitUntilDone:'),
        sel('resignFirstResponder'), NULL, 1);
    return { first: !!msg_b2(ptr(ptrHex), sel('isFirstResponder')) };
  },
  readText: function (ptrHex) {
    if (initError !== null) return { error: initError };
    const o = ptr(ptrHex);
    return {
      text: responds(o, 'text') ? cfStrToJs(msg_p2(o, sel('text'))) : null,
      placeholder: responds(o, 'placeholder') ? cfStrToJs(msg_p2(o, sel('placeholder'))) : null,
    };
  },
  isOn: function (ptrHex) {
    if (initError !== null) return { error: initError };
    const o = ptr(ptrHex);
    return { on: responds(o, 'isOn') ? !!msg_b2(o, sel('isOn')) : null };
  },
  // WKWebView DOM read for a guest without the Frida ObjC bridge. The caller passes
  // a WKWebView pointer found by the elements walk (no ObjC.choose needed).
  // evaluateJavaScript:completionHandler: takes two args, so it cannot ride
  // performSelectorOnMainThread (one object arg): an NSInvocation is
  // pre-built with BOTH arguments and only `-invoke` hops to the main thread
  // (calling WebKit from the RPC worker crashes — frida-gum#426). The
  // completion handler is nil (allowed); the result shuttles back via
  // document.title, which WKWebView mirrors into its `title` property. The
  // probe OVERWRITES the page title — acceptable for a probe (documented).
  webviewText: function (ptrHex, maxChars) {
    if (initError !== null) return { error: initError };
    const wk = ptr(ptrHex);
    const NSInvocationCls = objc_getClass(Memory.allocUtf8String('NSInvocation'));
    const selEval = sel('evaluateJavaScript:completionHandler:');
    const sig = msg_p3(wk, sel('methodSignatureForSelector:'), selEval);
    if (sig.isNull()) return { error: 'no method signature for evaluateJavaScript:' };
    const inv = msg_p3(NSInvocationCls, sel('invocationWithMethodSignature:'), sig);
    msg_v3(inv, sel('setTarget:'), wk);
    msg_v3(inv, sel('setSelector:'), selEval);
    const nonce = '' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
    const sentinel = String.fromCharCode(1) + 'VW:' + nonce;
    const js = nsStr("document.title = String.fromCharCode(1) + 'VW:' + '" + nonce + "' + "
        + "document.body.innerText.substring(0, " + maxChars + ")");
    const a2 = Memory.alloc(Process.pointerSize); a2.writePointer(js);
    const a3 = Memory.alloc(Process.pointerSize); a3.writePointer(NULL);
    msgArg(inv, sel('setArgument:atIndex:'), a2, 2);   // 0 = self, 1 = _cmd
    msgArg(inv, sel('setArgument:atIndex:'), a3, 3);   // nil completionHandler
    msgMain4(inv, sel('performSelectorOnMainThread:withObject:waitUntilDone:'),
        sel('invoke'), NULL, 1);
    // chr(1) sentinel via fromCharCode on BOTH engines — raw-string/JS escape nesting diverges
    // per-call nonce: a prior probe's lingering sentinel would match instantly with stale text
    for (let i = 0; i < 60; i++) {  // title propagation is async: bounded 3 s
      const title = cfStrToJs(msg_p2(wk, sel('title'))) || '';
      if (title.indexOf(sentinel) === 0) {
        return {
          url: cfStrToJs(msg_p2(msg_p2(wk, sel('URL')), sel('absoluteString'))),
          text: title.substring(sentinel.length),
        };
      }
      Thread.sleep(0.05);
    }
    return { error: 'webview text shuttle timed out (title never carried the sentinel)' };
  },
};
"""

# Cap handed to the webviewText export's innerText.substring(0, maxChars) —
# bounds the title-shuttle payload (a page's innerText can be megabytes).
WEBVIEW_MAX_CHARS = 8000


@dataclass(frozen=True)
class Element:
    label: str | None
    cls: str
    frame: tuple[float, float, float, float]  # guest pixels (vphone.sock space)
    depth: int
    hidden: bool
    ptr: str | None = None


def _element(row: dict) -> Element:
    frame = row["frame"]
    return Element(
        label=row.get("label"),
        cls=str(row.get("cls") or ""),
        frame=(
            float(frame["x"]),
            float(frame["y"]),
            float(frame["w"]),
            float(frame["h"]),
        ),
        depth=int(row.get("depth") or 0),
        hidden=bool(row.get("hidden")),
        ptr=row.get("ptr"),
    )


# Recovery-seam timeout: a SIGCONT over ssh must never hang a healing read.
_SIGCONT_TIMEOUT = 3.0


def sigcont(ssh: Any, host: Any, process: str) -> bool:
    """Resume a uniquely identified guest process. Return false when its PID is ambiguous or
    recovery fails.
    """
    if ssh is None:
        return False
    try:
        wanted = process.casefold()
        pids = [proc.pid for proc in host.processes() if proc.name.casefold() == wanted]
        if not pids:
            return False
        # pids are ints from the host's process table — shell-safe by shape
        rc, _, _ = ssh.run(
            "kill -CONT " + " ".join(str(pid) for pid in pids), timeout=_SIGCONT_TIMEOUT
        )
    except Exception:  # noqa: BLE001 — recovery must never mask the retried read
        return False
    return rc == 0


# Guest process state after a Frida spawn:
# ~1-2 s after ANY frida-spawned launch this guest's system STOPS the process
# (STAT T*) — an immediate post-resume STAT read races that window, so both
# rider sites (TrustBypassDriver's spawn arm, guest._spawn_via_frida) wait it
# out before the first read. Tests pin it to zero.
SPAWN_STOP_SETTLE = 2.0


def pid_stat(ssh: Any, pid: int) -> str | None:
    """STAT column for `pid` over ssh (`ps ax -o pid,stat`), None when absent
    or unreadable. Never raises — the spawn rider treats None as unverifiable."""
    if ssh is None:
        return None
    try:
        rc, out, _ = ssh.run(f"ps ax -o pid,stat | grep -w {int(pid)} | head -1", timeout=10.0)
    except Exception:  # noqa: BLE001 — verification must never crash the launch
        return None
    if rc != 0 or not out.strip():
        return None
    fields = out.split()
    return fields[1] if len(fields) >= 2 else None


def cont_pid(ssh: Any, pid: int) -> bool:
    """Best-effort `kill -CONT <pid>` over ssh (same D1 mechanics as sigcont,
    pid-based: spawn callers know the pid, no name resolution needed)."""
    if ssh is None:
        return False
    try:
        rc, _, _ = ssh.run(f"kill -CONT {int(pid)}", timeout=10.0)
    except Exception:  # noqa: BLE001
        return False
    return rc == 0


class ElementBridge:
    """Reuse one Frida attachment per process and retry once after a failed RPC."""

    def __init__(self, host: Any, *, ssh: Any = None) -> None:
        self._host = host
        self._ssh = ssh
        # process name -> (session, rpc handle): the per-process persistent
        # session and its once-loaded ELEMENTS_JS handle.
        self._sessions: dict[str, tuple[Any, Any]] = {}

    @property
    def host(self) -> Any:
        """The wrapped FridaHost — the launch fallback's spawn seam (the
        session threads it into guest.launch_app so a dead uiopen route can
        fall back to frida spawn+resume over the same forward/lifecycle)."""
        return self._host

    def frontmost_bundle_id(self) -> str | None:
        app = self._host.frontmost()
        return str(app.identifier) if app is not None else None

    def attach_frontmost(self) -> Any:
        """The frontmost app's PERSISTENT session (cached). Resolution is the
        attach-per-call era's, unchanged: app.name first, then the
        identifier's last path component; the name that attaches keys the
        cache."""
        return self._sessions[self._resolve_frontmost()][0]

    def _resolve_frontmost(self) -> str:
        """The frontmost app's cache key, attaching on miss — the resolution
        the attach-per-call era used (app.name, then the identifier's last
        path component); a cached candidate rides its session with no new
        attach. Returns the NAME that attached (the SIGCONT recovery needs
        it), raising the era's errors when nothing attaches."""
        app = self._host.frontmost()
        if app is None:
            raise FridaError(
                "no frontmost application to attach to",
                diagnosis="The device reports no foreground app — the lock screen or "
                "SpringBoard-only state. Unlock/wake first, or launch the app.",
            )
        candidates = [str(app.name), str(app.identifier).rsplit(".", 1)[-1]]
        for name in candidates:
            if name in self._sessions:
                return name
        for name in candidates:
            try:
                self._attach_and_cache(name)
            except FridaError:
                continue
            return name
        raise FridaError(
            f"frontmost app {app.identifier!r} matched no process (tried {candidates})",
            diagnosis="The app may have exited between the query and the attach; retry.",
        )

    def _acquire(self, process: str | None) -> str:
        """The cache key whose session is ready to read. Explicit process
        names attach straight; the frontmost path resolves candidates first
        (cache hits ride the resolved name without re-attaching)."""
        if process is not None:
            if process not in self._sessions:
                self._attach_and_cache(process)
            return process
        return self._resolve_frontmost()

    def _attach_and_cache(self, name: str) -> None:
        session = self._host.attach(name)
        self._sessions[name] = (session, session.rpc(ELEMENTS_JS))

    def _drop(self, name: str) -> None:
        """Close and forget the cached session for `name` (best-effort)."""
        cached = self._sessions.pop(name, None)
        if cached is not None:
            with suppress(Exception):  # teardown must never mask the heal
                cached[0].close()

    def close(self) -> None:
        """Detach every cached session — best-effort per session."""
        for name in list(self._sessions):
            self._drop(name)

    def _call(self, export: str, *args: Any, process: str | None = None) -> Any:
        name = self._acquire(process)
        try:
            return self._sessions[name][1].call(export, *args)
        except (FridaError, TimeoutError):
            # AppSensor self-heal: the session is presumed dead or the process
            # stopped (D2: a SIGSTOPped process HANGS the sync call — the
            # RpcHandle deadline surfaces it as TimeoutError) — close it,
            # drop it, SIGCONT the process over ssh (defensive: the read may
            # have left it stopped), then retry once.
            self._drop(name)
            sigcont(self._ssh, self._host, name)
            retry = self._acquire(process)
            try:
                return self._sessions[retry][1].call(export, *args)
            except (FridaError, TimeoutError):
                self._drop(retry)
                raise

    def elements(self) -> list[Element]:
        payload = self._call("elements")
        rows = payload.get("elements") or []
        return [_element(row) for row in rows if row.get("frame")]

    def windows(self, process: str = "SpringBoard") -> list[tuple[str | None, list[Element]]]:
        """Return each scene window’s class and elements in guest pixels."""
        payload = self._call("allwindows", process=process)
        return [
            (
                window.get("window"),
                [_element(row) for row in window.get("elements") or [] if row.get("frame")],
            )
            for window in payload.get("windows") or []
        ]

    def focus_insert(self, ptr: str, text: str) -> dict:
        """Focus the element at `ptr` and type `text` via insertText:."""
        return self._call("focusInsert", ptr, text)

    def resign_first_responder(self, ptr: str) -> dict:
        """Dismiss the keyboard by resigning first responder on the element."""
        return self._call("resignFirst", ptr)

    def read_text(self, ptr: str) -> dict:
        return self._call("readText", ptr)

    def is_on(self, ptr: str) -> bool | None:
        return self._call("isOn", ptr).get("on")

    def webview_text(self) -> dict:
        """Page text of the frontmost app's first WKWebView (evaluateJavaScript
        over the main queue via the NSInvocation hop — research §2, bridge-less
        adaptation). {"url", "text"} on success; {"error", "diagnosis"} when no
        webview is showing or the shuttle timed out — never a guess."""
        webviews = [e for e in self.elements() if "WKWebView" in e.cls and e.ptr]
        if not webviews:
            return {
                "error": "no WKWebView in the frontmost element tree",
                "diagnosis": "The app shows no web view on the current screen; "
                "navigate to one (and let the page load) first.",
            }
        payload = self._call("webviewText", webviews[0].ptr, WEBVIEW_MAX_CHARS)
        if payload.get("error"):
            return {
                "error": str(payload["error"]),
                "diagnosis": "evaluateJavaScript could not run or the title "
                "shuttle never returned — the page may still be loading, the "
                "web process may be busy, or the export failed to initialize; "
                "the attached error is the export's verbatim reason.",
            }
        return {"url": payload.get("url"), "text": payload.get("text")}

    def tappable(self, label: str) -> Element | None:
        wanted = label.casefold()
        for element in self.elements():
            if element.label and element.label.casefold() == wanted and not element.hidden:
                return element
        return None


# Read the current lock state with notifyutil -g. A change subscription can stay silent while the
# display is idle.
_LOCK_KEYS = (
    "com.apple.springboard.hasBlankedScreen",
    "com.apple.springboard.lockstate",
)
LOCKED_VALUE = 1
_LOCK_TIMEOUT = 3.5
_INT = re.compile(r"-?\d+")


def lock_state(ssh: Any) -> bool | None:
    """Locked=True/False via the one-shot `notifyutil -g` current-state
    getter. None = no key answered with a recognizable state — unknown is
    never guessed (an unrecognized nonzero state is not a guess either)."""
    for key in _LOCK_KEYS:
        try:
            rc, out, _ = ssh.run(f"notifyutil -g {key}", timeout=_LOCK_TIMEOUT)
        except Exception:  # noqa: BLE001 — probe down ⇒ try the next key
            continue
        if rc != 0:
            continue
        match = _INT.search(out)
        if match is None:
            continue
        state = int(match.group(0))
        if state == LOCKED_VALUE:
            return True
        if state == 0:
            return False
        return None
    return None


def classify_screen(bridge: ElementBridge, ssh: Any) -> dict:
    locked = lock_state(ssh)
    frontmost = bridge.frontmost_bundle_id()
    if locked is True:
        screen = "locked"
    elif locked is None:
        screen = "unconfirmed"
    elif frontmost and frontmost != "com.apple.springboard":
        screen = f"app:{frontmost}"
    else:
        screen = "home"
    return {"screen": screen, "lock_state": locked, "frontmost": frontmost}
