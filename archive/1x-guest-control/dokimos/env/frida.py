"""Forward the guest’s loopback Frida service over SSH and manage RPC sessions."""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Protocol

# healthy() probe cadence: frida-server comes up while the guest finishes
# booting, so a single immediate probe would flunk the capability mid-start.
HEALTH_RETRY_SECONDS = 0.5

# A stopped guest can block synchronous Frida exports indefinitely. Bound the call in a worker
# thread.
RPC_CALL_TIMEOUT = 20.0


class FridaError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class FridaProcess:
    pid: int
    name: str


class DeviceFactory(Protocol):
    """Returns the remote frida device for an address like `<ip>:27042` — a
    BARE host:port; add_remote_device rejects `http://` URLs."""

    def __call__(self, address: str) -> Any: ...


class ScriptFactory(Protocol):
    """Creates an unloaded script for a session (`session.create_script(src)`)."""

    def __call__(self, session: Any, js_source: str) -> Any: ...


def _remote_device(address: str) -> Any:
    # Import the native Frida module on demand. The API takes a bare host:port.
    import frida

    return frida.get_device_manager().add_remote_device(address)


# Forward to the guest’s loopback-bound Frida server.
GUEST_FRIDA_TARGET = ("127.0.0.1", 27042)


def _default_listener() -> Any:
    """Real bridge endpoint: a loopback listener on an ephemeral port."""
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    return listener


class ForwardedFrida:
    """Expose the guest Frida server through a local SSH forward."""

    def __init__(
        self,
        guest_ip: str,
        ssh_cfg: Any,
        *,
        host_factory: Callable[[str], FridaHost] | None = None,
        listener_factory: Callable[[], Any] | None = None,
        ssh_client_factory: Callable[[], Any] | None = None,
        transport: Any | None = None,
    ) -> None:
        self._guest_ip = guest_ip
        self._ssh_cfg = ssh_cfg
        self._transport = transport
        self._host_factory = host_factory or (lambda addr: FridaHost(addr))
        self._listener_factory = listener_factory or _default_listener
        self._ssh_client_factory = ssh_client_factory
        self._client: Any = None
        self._listener: Any = None
        self._inner: FridaHost | None = None

    def _ensure_bridge(self) -> FridaHost:
        if self._inner is not None:
            return self._inner
        import threading

        import paramiko

        from dokimos.env.transport import TunnelError, active_transport, is_lnp_denial

        t = self._transport or active_transport()
        try:
            target = t.endpoint(self._guest_ip, self._ssh_cfg)
        except TunnelError as exc:
            raise FridaError(
                f"guest transport for {self._guest_ip} failed", diagnosis=exc.diagnosis
            ) from exc

        def _dial() -> Any:
            c = (self._ssh_client_factory or paramiko.SSHClient)()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(
                target.host,
                port=target.port,
                username=self._ssh_cfg.user,
                password=self._ssh_cfg.password,
                timeout=self._ssh_cfg.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            return c

        try:
            client = _dial()
        except (OSError, paramiko.SSHException) as exc:
            # Relay only on the Local Network Privacy refusal.
            if is_lnp_denial(exc) and t.can_relay():
                try:
                    t.enable_relay(self._guest_ip, self._ssh_cfg)
                except TunnelError as terr:
                    raise FridaError(
                        f"frida SSH to {self._guest_ip} blocked and the relay failed",
                        diagnosis=terr.diagnosis,
                    ) from terr
                target = t.endpoint(self._guest_ip, self._ssh_cfg)
                client = _dial()
            else:
                raise
        transport = client.get_transport()
        if transport is None:
            raise FridaError(
                f"SSH transport to {self._guest_ip} had no channel",
                diagnosis="The SSH connection opened but its transport is gone — "
                "the guest sshd may have restarted; reconnect.",
            )
        listener = self._listener_factory()

        def _pump(src: Any, dst: Any) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for end in (src, dst):
                    with suppress(OSError):
                        end.close()

        def _acceptor() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return  # listener closed (teardown) — stop bridging
                try:
                    chan = transport.open_channel(
                        "direct-tcpip", GUEST_FRIDA_TARGET, conn.getpeername()
                    )
                except Exception:  # noqa: BLE001 — one refused client drops only
                    conn.close()
                    continue
                if chan is None:
                    conn.close()
                    continue
                threading.Thread(target=_pump, args=(conn, chan), daemon=True).start()
                threading.Thread(target=_pump, args=(chan, conn), daemon=True).start()

        threading.Thread(target=_acceptor, daemon=True).start()
        self._client, self._listener = client, listener
        self._inner = self._host_factory(f"127.0.0.1:{listener.getsockname()[1]}")
        return self._inner

    def healthy(self, timeout: float = 5.0) -> bool:
        return self._ensure_bridge().healthy(timeout=timeout)

    def processes(self) -> list[FridaProcess]:
        return self._ensure_bridge().processes()

    def frontmost(self) -> Any:
        return self._ensure_bridge().frontmost()

    def attach(self, name: str) -> FridaSession:
        return self._ensure_bridge().attach(name)

    def spawn(self, programs: list[str]) -> int:
        return self._ensure_bridge().spawn(programs)

    def resume(self, pid: int) -> None:
        self._ensure_bridge().resume(pid)

    def close(self) -> None:
        # A bare FridaHost holds nothing to close (its device reconnects per
        # call); the bridge below is the resource that must die.
        self._inner = None
        listener, self._listener = self._listener, None
        client, self._client = self._client, None
        if listener is not None:
            with suppress(OSError):
                listener.close()
        if client is not None:
            with suppress(Exception):  # teardown must never mask results
                client.close()


def _create_script(session: Any, js_source: str) -> Any:
    return session.create_script(js_source)


class FridaHost:
    """Connection to one guest's frida-server; device is created on first use."""

    def __init__(self, address: str, *, device_factory: DeviceFactory | None = None) -> None:
        self._address = address
        self._device_factory = device_factory or _remote_device
        self._device: Any = None

    def healthy(self, timeout: float = 5.0) -> bool:
        """True once `enumerate_processes()` answers — frida-server is up.

        A probe may fail for any transport reason while the guest boots, so
        failures retry until the deadline; a probe never raises.
        """
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._connected_device().enumerate_processes()
                return True
            except Exception:
                now = time.monotonic()
                if now >= deadline:
                    return False
                time.sleep(min(HEALTH_RETRY_SECONDS, deadline - now))

    def processes(self) -> list[FridaProcess]:
        try:
            raw = self._connected_device().enumerate_processes()
        except FridaError:
            raise
        except Exception as exc:
            raise FridaError(
                f"enumerate_processes via {self._address} failed: {exc}",
                diagnosis=(
                    f"{exc}. frida-server appears unreachable at {self._address} — check the "
                    "guest VM is booted and port 27042 is reachable from the host (direct "
                    "or via the SSH forward)."
                ),
            ) from exc
        return [FridaProcess(pid=int(p.pid), name=str(p.name)) for p in raw]

    def frontmost(self) -> Any:
        """The foreground application (frida Application or None).

        None is a legitimate answer (lock screen / SpringBoard-only states
        report no frontmost APPLICATION); errors are transport failures.
        """
        try:
            return self._connected_device().get_frontmost_application()
        except FridaError:
            raise
        except Exception as exc:
            raise FridaError(
                f"frontmost-application query via {self._address} failed: {exc}",
                diagnosis=f"{exc}. frida-server reachable but the query failed — the "
                "guest may be mid-boot; retry before treating as fatal.",
            ) from exc

    @staticmethod
    def _normalized(name: str) -> str:
        """Case-folded, alphanumeric-only form for tolerant name matching."""
        return "".join(c for c in name.casefold() if c.isalnum())

    def _match_process(self, name: str, procs: list[FridaProcess]) -> FridaProcess | None:
        """Find the process for `name`.

        Frida reports an iOS app's process name from the bundle's *display*
        name, which can differ from the Mach-O executable by separators and
        case — e.g. executable ``sportsbookdev`` vs Frida's ``sportsbook-dev``.
        Match case-insensitively first; only if nothing matches exactly fall
        back to an alphanumeric-normalized comparison. An ambiguous normalized
        match (two processes collapsing to the same form) is a hard error, never
        a silent pick.
        """
        wanted = name.casefold()
        for proc in procs:
            if proc.name.casefold() == wanted:
                return proc
        normalized = self._normalized(name)
        candidates = [p for p in procs if self._normalized(p.name) == normalized]
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            names = ", ".join(f"{p.name!r}" for p in candidates)
            raise FridaError(
                f"ambiguous frida process name {name!r}",
                diagnosis=(
                    f"{name!r} normalizes to {normalized!r}, matching multiple running "
                    f"processes: {names}. Pass the exact process name."
                ),
            )
        return None

    def attach(self, name: str) -> FridaSession:
        """Attach to a process by name (case-insensitive exact, then normalized)."""
        procs = self.processes()
        proc = self._match_process(name, procs)
        if proc is None:
            running = ", ".join(p.name for p in procs[:20]) or "none"
            raise FridaError(
                f"no running process matches {name!r}",
                diagnosis=(
                    f"Wanted {name!r}; running processes: {running}. Check the app is actually "
                    "running (it is launched during the drive step) and that frida-server is "
                    f"healthy at {self._address}."
                ),
            )
        try:
            session = self._connected_device().attach(proc.pid)
        except Exception as exc:
            raise FridaError(
                f"frida attach to {proc.name} (pid {proc.pid}) failed: {exc}",
                diagnosis=f"{exc}. The process may have exited between enumeration and attach.",
            ) from exc
        return FridaSession(session)

    def spawn(self, programs: list[str]) -> int:
        """Spawn by program list (frida's device.spawn contract; the launch
        fallback passes the bundle id as the single entry). Deliberately
        thin — no FridaError wrapping: the caller (env/guest.launch_app)
        folds any failure into its both-routes diagnosis."""
        return int(self._connected_device().spawn(programs))

    def resume(self, pid: int) -> None:
        """Resume a spawned pid; same thin-delegation rule as spawn()."""
        self._connected_device().resume(pid)

    def _connected_device(self) -> Any:
        if self._device is None:
            try:
                self._device = self._device_factory(self._address)
            except Exception as exc:
                raise FridaError(
                    f"connecting to frida-server at {self._address} failed: {exc}",
                    diagnosis=(
                        f"{exc}. frida-server is not reachable at {self._address} — check "
                        "the guest VM is booted and port 27042 is reachable from the host."
                    ),
                ) from exc
        return self._device


class FridaSession:
    """One attached process; create scripts via `create_script(source)`
    (load-time hooks) or `rpc(js_source)` (call/response)."""

    def __init__(self, session: Any, script_factory: ScriptFactory | None = None) -> None:
        self._session = session
        self._script_factory = script_factory or _create_script

    def create_script(self, source: str) -> Any:
        """Unloaded script on the wrapped session — caller-owned from here on.

        For load-time hook scripts that carry no rpc.exports (the SecTrust
        bypass); `rpc()` stays the path for call/response scripts. Replaces
        direct access to `session._session`.
        """
        return self._script_factory(self._session, source)

    def rpc(self, js_source: str, *, timeout: float = RPC_CALL_TIMEOUT) -> RpcHandle:
        return RpcHandle(self._session, self._script_factory, js_source, timeout=timeout)

    def stream(self, js_source: str, on_event: Callable[[Any], None]) -> StreamHandle:
        """Load a long-lived script whose guest ``send()``s arrive on
        ``on_event`` (the caller's thread) — the PUSH half of this wrapper,
        beside ``rpc()``'s request/response. Load is eager (a stream exists to
        run); teardown is ``StreamHandle.close()``.
        """
        return StreamHandle(
            self._session, self._script_factory, js_source, on_event=on_event
        ).start()

    def on_detached(self, handler: Callable[[str], None]) -> None:
        """Run ``handler(reason)`` the instant the session detaches (process
        death, frida-server restart). This is a SIGNAL, not a poll: liveness
        arrives when it happens and carries the reason a ``ps`` poll never did.
        """

        def _on_detached(reason: Any, *_rest: Any) -> None:
            handler(str(reason))

        try:
            self._session.on("detached", _on_detached)
        except Exception as exc:
            raise FridaError(
                f"registering the detach handler failed: {exc}",
                diagnosis=(
                    f"{exc}. The session may already be detached; a stream that "
                    "cannot observe detach should fall back to the process-table probe."
                ),
            ) from exc

    def close(self) -> None:
        try:
            self._session.detach()
        except Exception as exc:
            raise FridaError(
                f"detaching frida session failed: {exc}",
                diagnosis=(
                    f"{exc}. Session teardown failed; the guest frida-server may have "
                    "restarted. Continuing only leaks a guest-side session."
                ),
            ) from exc


class RpcHandle:
    """Load the script on first use and bound synchronous export calls."""

    def __init__(
        self,
        session: Any,
        script_factory: ScriptFactory,
        js_source: str,
        *,
        timeout: float = RPC_CALL_TIMEOUT,
    ) -> None:
        self._session = session
        self._script_factory = script_factory
        self._js_source = js_source
        self._timeout = timeout
        self._script: Any = None

    def call(self, name: str, *args: Any) -> Any:
        import threading

        result: dict[str, Any] = {}
        done = threading.Event()

        def _invoke() -> None:
            try:
                result["value"] = self._call_now(name, args)
            except Exception as exc:  # re-raised below on the caller's thread
                result["exc"] = exc
            finally:
                done.set()

        worker = threading.Thread(target=_invoke, daemon=True, name=f"rpc-call-{name}")
        worker.start()
        if not done.wait(self._timeout):
            raise TimeoutError(
                f"rpc export {name!r} did not answer within {self._timeout}s — the "
                "process is likely stopped or wedged (a SIGSTOPped process HANGS the "
                "sync rpc call; real failures raise instead). SIGCONT the process and "
                "retry on a fresh session; if it is not stopped, the export itself is "
                "stuck guest-side."
            )
        if "exc" in result:
            raise result["exc"]
        return result["value"]

    def _call_now(self, name: str, args: tuple[Any, ...]) -> Any:
        """The pre-timeout call body: lazy load, export lookup, sync invoke."""
        if self._script is None:
            self._load()
        try:
            export = getattr(self._script.exports, name)
        except AttributeError as exc:
            raise FridaError(
                f"rpc export {name!r} not found in script",
                diagnosis=(
                    f"The injected JS defines no rpc.exports.{name} — wrong export name "
                    "or a script bug."
                ),
            ) from exc
        try:
            return export(*args)
        except Exception as exc:
            raise FridaError(
                f"rpc export {name!r} raised: {exc}",
                diagnosis=(
                    f"{exc}. The injected JS threw inside {name}() — the observation did "
                    "not happen; treat as needs-manual-review, not a confirmed finding."
                ),
            ) from exc

    def unload(self) -> None:
        """Unload the script (no-op when nothing is loaded); the next `call` reloads."""
        script = self._script
        if script is None:
            return
        self._script = None
        try:
            script.unload()
        except Exception as exc:
            raise FridaError(
                f"unloading frida script failed: {exc}",
                diagnosis=f"{exc}. The script stays loaded guest-side; the session can "
                "still be closed.",
            ) from exc

    def _load(self) -> None:
        try:
            script = self._script_factory(self._session, self._js_source)
            script.load()
        except Exception as exc:
            self._script = None
            raise FridaError(
                f"creating/loading frida script failed: {exc}",
                diagnosis=(
                    f"{exc}. The injected JS failed to compile or load — check the script "
                    "source and the guest frida-server version."
                ),
            ) from exc
        self._script = script


class StreamHandle:
    """A loaded, long-lived Frida script that PUSHES messages to the host.

    Guest ``send()`` arrives on ``on_event`` (Frida's own message thread, so
    the consumer must be thread-safe); ``post()`` sends host→guest. Load is
    eager — a stream exists to run. Teardown mirrors ``RpcHandle`` (unload,
    never mask results); closing the session is the caller's.
    """

    def __init__(
        self,
        session: Any,
        script_factory: ScriptFactory,
        js_source: str,
        *,
        on_event: Callable[[Any], None],
    ) -> None:
        self._session = session
        self._script_factory = script_factory
        self._js_source = js_source
        self._on_event = on_event
        self._script: Any = None

    def start(self) -> StreamHandle:
        try:
            script = self._script_factory(self._session, self._js_source)
            # Register BEFORE load: a script that sends during load must not
            # land before the handler is wired.
            script.on("message", self._on_message)
            script.load()
        except Exception as exc:
            self._script = None
            raise FridaError(
                f"creating/loading stream script failed: {exc}",
                diagnosis=(
                    f"{exc}. The injected JS failed to compile or load — check the script "
                    "source and the guest frida-server version."
                ),
            ) from exc
        self._script = script
        return self

    def _on_message(self, message: Any, _data: Any) -> None:
        # A guest send() arrives as {"type": "send", "payload": ...}. Anything
        # else (error/log) is not a state event, and a consumer bug must never
        # take down Frida's own callback thread.
        if isinstance(message, dict) and message.get("type") == "send":
            with suppress(Exception):  # a bad consumer must not kill the stream
                self._on_event(message.get("payload"))

    def post(self, payload: dict) -> None:
        """Send a host→guest message (`recv()` on the script side)."""
        if self._script is not None:
            self._script.post(payload)

    def unload(self) -> None:
        script = self._script
        if script is None:
            return
        self._script = None
        try:
            script.unload()
        except Exception as exc:
            raise FridaError(
                f"unloading stream script failed: {exc}",
                diagnosis=f"{exc}. The script stays loaded guest-side; the session can "
                "still be closed.",
            ) from exc

    def close(self) -> None:
        self.unload()
