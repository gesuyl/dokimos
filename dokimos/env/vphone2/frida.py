"""Opt-in Frida deep analysis on the vphone 2.x guest.

The default 2.x path needs no Frida. This module is the **opt-in deeper mode**
(`config.frida_deep = true`): it runs a `frida-server` on the guest (as a launchd
daemon via `services.load`) and attaches in-process to observe what the proxy
cannot — the app's own HTTP requests *before* TLS, and keychain writes.

Frida runs in-app, so it sees plaintext even when the app pins and rejects our
CA; that is the point of this mode.
"""

from __future__ import annotations

import contextlib
import functools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dokimos.env.vphone2.cli import LaunchpadCLI
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.session import VphoneSession

FRIDA_REMOTE_PORT = 27042
_GUEST_SERVER = "/private/var/dokimos/frida-server"
_GUEST_AGENT = "/private/var/dokimos/frida-agent.dylib"
_GUEST_PLIST = "/private/var/dokimos/re.dokimos.frida.plist"
_LABEL = "re.dokimos.frida"

_PLIST_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key><array>
    <string>{server}</string>
    <string>-l</string><string>0.0.0.0:{port}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
"""

# In-app hooks, via the ObjC **runtime C API** (this frida-server build exposes
# no JS `ObjC` bridge, but `objc_msgSend` and friends are reachable). Reports
# arrive as `send()` messages.
_URLSESSION_AGENT = """
function _report(payload) { try { send(payload); } catch (e) {} }
const _g = function (name) { return Module.getGlobalExportByName(name); };
const _getClass = new NativeFunction(_g('objc_getClass'), 'pointer', ['pointer']);
const _selReg = new NativeFunction(_g('sel_registerName'), 'pointer', ['pointer']);
const _getMethod = new NativeFunction(
  _g('class_getInstanceMethod'), 'pointer', ['pointer', 'pointer']);
const _getImpl = new NativeFunction(_g('method_getImplementation'), 'pointer', ['pointer']);
const _msgSend = new NativeFunction(_g('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const _utf8 = new NativeFunction(_g('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
function _sel(name) { return _selReg(Memory.allocUtf8String(name)); }
function _str(obj) {
  if (obj.isNull()) return '';
  try {
    const s = _utf8(obj, _sel('UTF8String'));
    return s.isNull() ? '' : s.readUtf8String();
  } catch (e) { return ''; }
}
function _hook(className, selName) {
  try {
    const cls = _getClass(Memory.allocUtf8String(className));
    if (cls.isNull()) return false;
    const method = _getMethod(cls, _sel(selName));
    if (method.isNull()) return false;
    Interceptor.attach(_getImpl(method), {
      onEnter(args) {
        try {
          const req = args[2];  // self, _cmd, request[, ...]
          const url = _msgSend(req, _sel('URL'));
          _report({ t: 'request', url: _str(_msgSend(url, _sel('absoluteString'))),
                    method: _str(_msgSend(req, _sel('HTTPMethod'))) });
        } catch (e) { _report({ t: 'error', e: String(e) }); }
      }
    });
    return true;
  } catch (e) { _report({ t: 'error', e: String(e) }); return false; }
}
// NSURLSessionTask.resume fires for every task regardless of the API used
// (Swift async `data(for:)` does not call the ObjC dataTask selectors).
function _hookTask(className, selName) {
  try {
    const cls = _getClass(Memory.allocUtf8String(className));
    if (cls.isNull()) return false;
    const method = _getMethod(cls, _sel(selName));
    if (method.isNull()) return false;
    Interceptor.attach(_getImpl(method), {
      onEnter(args) {
        try {
          const task = args[0];
          let req = _msgSend(task, _sel('originalRequest'));
          if (req.isNull()) req = _msgSend(task, _sel('currentRequest'));
          const url = _msgSend(req, _sel('URL'));
          _report({ t: 'request', url: _str(_msgSend(url, _sel('absoluteString'))),
                    method: _str(_msgSend(req, _sel('HTTPMethod'))) });
        } catch (e) { _report({ t: 'error', e: String(e) }); }
      }
    });
    return true;
  } catch (e) { _report({ t: 'error', e: String(e) }); return false; }
}
const hooked = [
  _hook('NSURLSession', 'dataTaskWithRequest:completionHandler:'),
  _hook('NSURLSession', 'dataTaskWithRequest:'),
  _hookTask('NSURLSessionTask', 'resume')
];
_report({ t: 'hooks', installed: hooked });

// Keychain writes: the item a plain app stores.
['SecItemAdd', 'SecItemCopyMatching'].forEach(function (name) {
  try {
    Interceptor.attach(_g(name), { onEnter(args) { _report({ t: 'keychain', op: name }); } });
  } catch (e) {}
});

// Pinning / TLS-trust bypass: force the app's own trust decisions to pass, so a
// pinned app's traffic still reaches the proxy (the request hook above is the
// in-app check; this is for interactive capture/tamper).
['SecTrustEvaluateWithError', 'SecTrustEvaluate'].forEach(function (name) {
  try {
    Interceptor.attach(_g(name), { onLeave(retval) { retval.replace(ptr(1)); } });
    _report({ t: 'bypass', hook: name });
  } catch (e) { _report({ t: 'error', e: 'bypass ' + name + ' ' + e }); }
});
try {
  // Force SSL_VERIFY_NONE on every context.
  Interceptor.attach(_g('SSL_set_verify'), {
    onEnter(args) { args[1] = ptr(0); }
  });
  _report({ t: 'bypass', hook: 'SSL_set_verify' });
} catch (e) {}
"""


class FridaError(Exception):
    def __init__(self, message: str, *, diagnosis: str) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


def run_bounded[T](fn: Callable[[], T], *, timeout: float | None, what: str) -> T:
    """Run ``fn`` but give up after ``timeout`` seconds.

    A wedged frida-server makes ``device.attach`` / ``script.load`` /
    ``exports_sync.scan`` block forever; a frida call cannot be interrupted, so
    the only portable bound is to run it on a daemon thread and abandon it. On
    expiry a :class:`FridaError` is raised so the caller can degrade instead of
    hanging the run. ``timeout=None`` runs inline (tests, callers that bound
    elsewhere).
    """
    if timeout is None:
        return fn()
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised on the caller's thread
            box["error"] = exc

    thread = threading.Thread(target=_worker, name=f"frida-{what}", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise FridaError(
            f"frida {what} exceeded {timeout:g}s",
            diagnosis="the guest frida-server did not answer; the deep phase was abandoned",
        )
    if "error" in box:
        raise box["error"]
    return box["value"]


@dataclass
class DeepResult:
    requests: list[dict[str, Any]] = field(default_factory=list)
    keychain_ops: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    hooks: list[Any] = field(default_factory=list)
    bypass: list[Any] = field(default_factory=list)
    memory: dict[str, list[str]] = field(default_factory=dict)

    @property
    def urls(self) -> list[str]:
        return [str(r.get("url")) for r in self.requests if r.get("url")]


def _guest_ipv4(session: VphoneSession) -> str:
    try:
        network = session.call("device.network")
    except Vphone2Error:
        return ""
    for address in network.get("addresses", []):
        text = str(address)
        if text.startswith("en0 ") and "." in text:
            return text.rsplit(" ", 1)[-1].strip()
    return ""


def ensure_frida_server(
    cli: LaunchpadCLI, machine: str, session: VphoneSession, binary: Path
) -> None:
    """Push ``binary`` and run it as a launchd daemon (idempotent)."""
    if not binary.is_file():
        raise FridaError(
            f"frida-server not found at {binary}",
            diagnosis="set frida_server in dokimos.toml (extract it from the "
            "re.frida.server package), or run `bootstrap.packages` on the guest",
        )
    cli.guest_push(machine, binary, _GUEST_SERVER)
    session.call("files.chmod", {"path": _GUEST_SERVER, "mode": "755"})
    # frida-server loads its agent dylib from beside itself.
    agent = binary.parent / "frida-agent.dylib"
    if agent.is_file():
        cli.guest_push(machine, agent, _GUEST_AGENT)
    import base64

    plist = _PLIST_TEMPLATE.format(label=_LABEL, server=_GUEST_SERVER, port=FRIDA_REMOTE_PORT)
    session.call(
        "files.write",
        {
            "path": _GUEST_PLIST,
            "content": base64.b64encode(plist.encode()).decode(),
            "encoding": "base64",
        },
    )
    with contextlib.suppress(Vphone2Error):
        session.call("services.load", {"paths": [_GUEST_PLIST]})
    with contextlib.suppress(Vphone2Error):
        session.call("services.start", {"label": _LABEL})


def connect(session: VphoneSession) -> Any:
    """The frida device for the running guest's frida-server."""
    try:
        import frida
    except ImportError as exc:  # pragma: no cover - frida is a declared dep
        raise FridaError("frida is not installed", diagnosis="uv sync") from exc
    ip = _guest_ipv4(session)
    if not ip:
        raise FridaError(
            "could not resolve the guest IP", diagnosis="device.network lacked an en0 IPv4"
        )
    return frida.get_device_manager().add_remote_device(f"{ip}:{FRIDA_REMOTE_PORT}")


def capture_in_process(
    device: Any,
    target: int | str,
    *,
    drive: Callable[[], None],
    settle: float = 1.5,
    timeout: float | None = None,
) -> DeepResult:
    """Attach to ``target`` (a running pid/bundle), install hooks, run ``drive``.

    ``drive`` must NOT relaunch the app (pass ``launch=False``): the caller
    launches once, we attach and hook that pid, then the drive foregrounds and
    taps the same process. Frida **spawn** is deliberately avoided — it crashes
    process init on this guest — so the caller owns the launch.

    ``timeout`` bounds attach/load (see :func:`run_bounded`); the drive itself
    runs on the caller's thread so an abandoned attach can never race it.
    """
    result = DeepResult()

    def _on_message(message: dict[str, Any], _data: Any) -> None:
        if message.get("type") != "send":
            return
        payload = message.get("payload") or {}
        if payload.get("t") == "request":
            result.requests.append(payload)
        elif payload.get("t") == "keychain":
            result.keychain_ops.append(payload)
        elif payload.get("t") == "hooks":
            result.hooks.append(payload.get("installed"))
        elif payload.get("t") == "bypass":
            result.bypass.append(payload.get("hook"))
        elif payload.get("t") == "error":
            result.errors.append(str(payload.get("e")))

    session = run_bounded(lambda: device.attach(target), timeout=timeout, what="attach")
    script = session.create_script(_URLSESSION_AGENT)
    script.on("message", _on_message)
    run_bounded(script.load, timeout=timeout, what="load")
    try:
        drive()
        time.sleep(settle)
    finally:
        with contextlib.suppress(Exception):
            script.unload()
        with contextlib.suppress(Exception):
            session.detach()
    return result


# Scan the process's readable memory for credential-shaped ASCII (the "deep
# dynamic" secret-hunt the data plane can't do on disk). Hex byte patterns.
#
# The scan is chunked and time-budgeted: one `Memory.scanSync` over a multi-
# hundred-MB range can block for minutes (DVIA loads ~400 MB), so each range is
# walked in 4 MB slices and the whole call stops once `budgetMs` elapses.
_SCAN_JS = """
var CHUNK = 4 * 1024 * 1024;
rpc.exports = {
  scan: function (pattern, budgetMs) {
    var hits = [];
    var deadline = Date.now() + (budgetMs || 15000);
    var ranges = Process.enumerateRanges('r--');
    for (var i = 0; i < ranges.length && hits.length < 50; i++) {
      var r = ranges[i];
      for (var off = 0; off < r.size && hits.length < 50; off += CHUNK) {
        if (Date.now() > deadline) return hits;
        var size = Math.min(CHUNK, r.size - off);
        try {
          var m = Memory.scanSync(r.base.add(off), size, pattern);
          for (var j = 0; j < m.length && hits.length < 50; j++) {
            hits.push(m[j].address.toString());
          }
        } catch (e) {}
      }
    }
    return hits;
  }
};
"""

_MEMORY_PATTERNS: dict[str, str] = {
    "tok_": "74 6f 6b 5f",
    "sk_": "73 6b 5f",
    "eyJ": "65 79 4a",  # JWT prefix
    "Bearer": "42 65 61 72 65 72",
    "AKIA": "41 4b 49 41",  # AWS access key id
}


def scan_memory(
    device: Any,
    target: int | str,
    patterns: dict[str, str] | None = None,
    *,
    timeout: float | None = None,
    budget_ms: int = 15000,
) -> dict[str, list[str]]:
    """Scan the running process's readable memory for credential prefixes.

    Returns ``{pattern_name: [addresses]}`` for the patterns that hit (readable
    ranges only; capped per pattern). ``timeout`` bounds attach/load/scan (see
    :func:`run_bounded`); ``budget_ms`` bounds each pattern's scan in-process.
    """
    session = run_bounded(lambda: device.attach(target), timeout=timeout, what="attach")
    script = session.create_script(_SCAN_JS)
    run_bounded(script.load, timeout=timeout, what="load")
    try:
        found: dict[str, list[str]] = {}
        for name, pattern in (patterns or _MEMORY_PATTERNS).items():
            scan = functools.partial(script.exports_sync.scan, pattern, budget_ms)
            hits = run_bounded(scan, timeout=timeout, what=f"scan:{name}") or []
            if hits:
                found[name] = [str(h) for h in hits]
        return found
    finally:
        with contextlib.suppress(Exception):
            script.unload()
        with contextlib.suppress(Exception):
            session.detach()
