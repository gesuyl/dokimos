"""Manage process-local guest TLS test instrumentation."""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from dokimos.env.elements import SPAWN_STOP_SETTLE, ElementBridge, cont_pid, pid_stat
from dokimos.env.frida import FridaSession

# Report installed hooks separately from traffic that exercises them.
BYPASS_JS = r"""
'use strict';
// PRIMARY: iOS 26.1 URLSession trust runs in libboringssl and never calls the
// public SecTrustEvaluate* exports. Rewriting both custom-verify callbacks to
// ssl_verify_ok defeats system-trust refusal AND challenge-layer pinning.
const okVerify = new NativeCallback(function (ssl, outAlert) { return 0; }, // ssl_verify_ok
  'int', ['pointer', 'pointer']);
function armCustomVerify(name) {
  const addr = Module.getGlobalExportByName(name);
  if (!addr) { send({hooked: name, ok: false, layer: 'boringssl'}); return; }
  Interceptor.attach(addr, { onEnter: function (args) { args[2] = okVerify; } });
  send({hooked: name, ok: true, layer: 'boringssl'});
}
armCustomVerify('SSL_set_custom_verify');
armCustomVerify('SSL_CTX_set_custom_verify');
// Engagement signature: SecTrustEvaluateFastAsync fires once per GENUINE
// verdict and goes QUIET once the rewrite is engaged (it short-circuits below
// CFNetwork's validation). Observation only — never replaced (Apple-internal
// signature, unneeded).
const counters = {};
function bump(name) {
  counters[name] = (counters[name] || 0) + 1;
  send({count: name, n: counters[name]});
}
(function () {
  const addr = Module.getGlobalExportByName('SecTrustEvaluateFastAsync');
  if (addr) Interceptor.attach(addr,
    { onEnter: function () { bump('SecTrustEvaluateFastAsync'); } });
})();
// LEGACY coverage: embedded-SDK callers (RN/Expo-class apps) still call the
// public SecTrustEvaluate* exports in-process.
function replaceExport(name, retType, argTypes, impl) {
  const addr = Module.getGlobalExportByName(name);
  if (!addr) { send({hooked: name, ok: false, layer: 'legacy'}); return; }
  Interceptor.replace(addr, new NativeCallback(impl, retType, argTypes));
  send({hooked: name, ok: true, layer: 'legacy'});
}
replaceExport('SecTrustEvaluateWithError', 'bool', ['pointer', 'pointer'],
  function (trust, error) { return 1; });
// frida 17: Memory.writeU32 is GONE (calling it raises TypeError) — the
// NativePointer method is the replacement.
replaceExport('SecTrustEvaluate', 'int', ['pointer', 'pointer'],
  function (trust, result) { if (!result.isNull()) result.writeU32(1); return 0; });
// Async variants: the completion BLOCK is invoked manually — a block's
// function pointer lives at +0x10 (isa + flags + reserved).
replaceExport('SecTrustEvaluateAsyncWithError', 'bool', ['pointer', 'pointer'],
  function (trust, completion) {
    new NativeFunction(completion.add(0x10).readPointer(), 'void',
      ['pointer', 'bool', 'pointer'])(completion, 1, NULL);
    return 1;
  });
replaceExport('SecTrustEvaluateAsync', 'bool', ['pointer', 'pointer'],
  function (trust, callback) {
    new NativeFunction(callback.add(0x10).readPointer(), 'void',
      ['pointer', 'uint'])(callback, 1);
    return 1;
  });
send({status: 'tls-trust-bypass-v2-loaded'});
"""


class TrustBypassDriver:
    """Attach and manage the trust instrumentation for one guest app process."""

    def __init__(
        self,
        host: Any,
        process_name: str,
        bundle_id: str | None = None,
        *,
        on_message: Callable[[dict], None] | None = None,
        ssh: Any = None,
    ) -> None:
        self._host = host
        self._process_name = process_name
        self._bundle_id = bundle_id
        self._on_message = on_message
        self._ssh = ssh
        self._session: FridaSession | None = None
        self._script: Any = None
        self._hooked: dict[str, bool] = {}
        self._counts: dict[str, int] = {}

    def start(self) -> dict:
        """Start instrumentation and report the attachment or spawn outcome."""
        try:
            session = self._host.attach(self._process_name)
            pid: int | None = None
        except Exception:
            if self._bundle_id is None:
                raise
            pid = self._host.spawn([self._bundle_id])
            session = self._host.attach(self._process_name)  # name-attach to the spawn
        script = session.create_script(BYPASS_JS)
        script.on("message", self._handle_message)
        script.load()
        # Held BEFORE the rider: a verification miss calls stop(), which must
        # tear this session down — never leak a loaded hook script.
        self._session = session
        self._script = script
        pid_result: dict = {}
        if pid is not None:
            self._host.resume(pid)
            pid_result = self._verify_spawned(pid)
        result: dict = {"mode": "spawn" if pid is not None else "attach", "pid": pid, "ok": True}
        result.update(pid_result)
        return result

    def _verify_spawned(self, pid: int) -> dict:
        """Check that the spawned process is runnable, resuming it once when necessary."""
        if self._ssh is not None:
            time.sleep(SPAWN_STOP_SETTLE)
        stat = pid_stat(self._ssh, pid)
        started_stopped = stat is not None and stat.startswith("T")
        if started_stopped:
            cont_pid(self._ssh, pid)
            stat = pid_stat(self._ssh, pid)
        if stat is None:
            self.stop()
            return {
                "ok": False,
                "started_stopped": False,
                "diagnosis": (
                    f"could not read the guest STAT for spawned pid {pid} over the ssh "
                    "seam — the launch is UNVERIFIED, not proven running (on this guest "
                    "every frida-spawned app is system-stopped within ~2 s). Pass the SSH handle "
                    "or use the attach arm."
                ),
            }
        if not stat.startswith("S"):
            self.stop()
            after = "one kill -CONT" if started_stopped else "resume"
            return {
                "ok": False,
                "started_stopped": started_stopped,
                "diagnosis": (
                    f"spawned pid {pid} sits at guest STAT {stat} after {after} — the "
                    "post-launch system stop did not clear; a CONT that does "
                    "not stick is a wedged launch, not a slow one. The session was "
                    "stopped — never a success over a wedged launch."
                ),
            }
        bridge = ElementBridge(self._host, ssh=self._ssh)
        try:
            bridge.elements()
        except Exception as exc:  # noqa: BLE001 — any failure is a verification miss
            self.stop()
            return {
                "ok": False,
                "started_stopped": False,  # S* — the miss is the scene, not the stop
                "diagnosis": (
                    f"spawned pid {pid} reached STAT {stat} but the drivability element "
                    f"read failed: {type(exc).__name__}: {exc}. The scene is not "
                    "provably readable (research: rpc can answer a stopped process — "
                    "the STAT gate above is the stop oracle, this read proves the "
                    "scene). The session was stopped."
                ),
            }
        finally:
            bridge.close()  # one-shot read — drop its guest session, best-effort
        return {"ok": True, "started_stopped": False}

    def healthy(self) -> bool:
        """True while the driver holds the session (started, not stopped).

        Held-state check, deliberately NOT a frida round-trip: the driver
        runs no heartbeat — the caller that holds it decides how hard to
        probe (AGENTS.md: liveness is not health; the flow store decides).
        """
        return self._session is not None

    def engagement(self) -> dict:
        """Return hook status and interception counts."""
        return {"hooked": dict(self._hooked), "counts": dict(self._counts)}

    def stop(self) -> None:
        """Unload (best-effort) and close the session; no-op when not started.

        Unload failures are suppressed — the close still runs, and the hooks
        die with the session either way.
        """
        script, self._script = self._script, None
        if script is not None:
            with suppress(Exception):
                script.unload()
        session, self._session = self._session, None
        if session is not None:
            session.close()
        self._hooked.clear()
        self._counts.clear()

    def __enter__(self) -> TrustBypassDriver:
        result = self.start()
        if result.get("ok") is False:
            # Never hand out an unverified bypass: start() already stopped the
            # session on the miss (and __exit__ never fires when __enter__
            # raises), so the raise is the only honest exit.
            raise RuntimeError(
                f"unverified spawn (started_stopped={result.get('started_stopped')}): "
                f"{result.get('diagnosis', 'start() reported ok False')}"
            )
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _handle_message(self, message: dict, _data: Any) -> None:
        """Frida (message, data) callback: bookkeep hooked:ok flags and count
        events, forward."""
        payload = message.get("payload")
        if not isinstance(payload, dict):
            payload = None
        if payload is not None and "hooked" in payload:
            self._hooked[str(payload["hooked"])] = bool(payload["ok"])
        if payload is not None and "count" in payload:
            name = str(payload["count"])
            self._counts[name] = max(self._counts.get(name, 0), int(payload.get("n", 0)))
        if self._on_message is not None:
            self._on_message(payload if payload is not None else message)
