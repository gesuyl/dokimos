"""The control client against a socketpair supervisor that speaks the protocol."""

from __future__ import annotations

import contextlib
import socket
import threading
from typing import Any

import pytest

from dokimos.guest.action import Action
from dokimos.guest.client import PROTOCOL_VERSION, ControlClient
from dokimos.guest.events import GuestEvent
from dokimos.guest.faults import EnvironmentFault, Fault, TargetFault
from dokimos.guest.predicate import parse
from dokimos.guest.protocol import (
    FrameDecoder,
    encode_frame,
    event_message,
    response_error,
    response_ok,
)
from dokimos.guest.state import Converged


class FakeSupervisor:
    """A socketpair peer that answers the wire protocol for client tests."""

    def __init__(self, sock: socket.socket, *, token: str = "secret") -> None:
        self.sock = sock
        self.token = token
        self.seq = 0
        self.received: list[dict[str, Any]] = []
        self.on: dict[str, Any] = {}  # method -> result | callable(params, rid)
        self._decoder = FrameDecoder()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def send(self, message: dict[str, Any]) -> None:
        with self._lock, contextlib.suppress(OSError):
            self.sock.sendall(encode_frame(message))

    def push(self, kind: str, *, data: dict[str, Any] | None = None, t_guest: float = 0.0) -> None:
        self.seq += 1
        self.send(
            event_message(
                GuestEvent(seq=self.seq, kind=kind, t_guest=t_guest, t_host=0.0, data=data or {})
            )
        )

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()

    def _loop(self) -> None:
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            for message in self._decoder.feed(chunk):
                self.received.append(message)
                self._handle(message)

    def _handle(self, message: dict[str, Any]) -> None:
        if message.get("type") != "request":
            return
        rid = message["id"]
        method = message["method"]
        params = message.get("params") or {}
        handler = self.on.get(method)
        if callable(handler):
            handler(params, rid)
            return
        if handler is not None:
            self.send(response_ok(rid, handler))
            return
        if method == "hello":
            if params.get("token") != self.token:
                self.send(response_error(rid, Fault.ENVIRONMENT, "bad token"))
            else:
                self.send(
                    response_ok(
                        rid, {"protocol": PROTOCOL_VERSION, "guest": "fake", "seq": self.seq}
                    )
                )
            return
        self._default(method, rid)

    def _default(self, method: str, rid: int) -> None:
        if method in ("ping", "start"):
            self.send(response_ok(rid, {}))
        elif method == "launch":
            self.push("process_started", data={"pid": 4242})
            self.send(response_ok(rid, {"pid": 4242}))
        elif method == "converge":
            self.send(response_ok(rid, {"settled": True}))
        elif method == "act":
            self.send(response_ok(rid, {"ok": True}))
        elif method == "read":
            self.send(response_ok(rid, {"value": 7}))
        else:
            self.send(response_error(rid, Fault.DOKIMOS, f"no such method: {method}"))


def _connect(
    *, token: str = "secret", fake_token: str = "secret"
) -> tuple[ControlClient, FakeSupervisor]:
    client_sock, server_sock = socket.socketpair()
    fake = FakeSupervisor(server_sock, token=fake_token)
    client = ControlClient(client_sock, token=token)
    return client, fake


def test_handshake_then_ping():
    client, fake = _connect()
    client.handshake()
    assert client.ping() >= 0.0
    client.close()
    fake.close()


def test_bad_token_is_an_environment_fault():
    client, fake = _connect(token="wrong")
    with pytest.raises(EnvironmentFault) as exc:
        client.handshake()
    assert "bad token" in str(exc.value)
    client.close()
    fake.close()


def test_protocol_mismatch_is_classified():
    client_sock, server_sock = socket.socketpair()
    fake = FakeSupervisor(server_sock)
    fake.on["hello"] = {"protocol": 999, "guest": "fake", "seq": 0}
    client = ControlClient(client_sock, token="secret")
    with pytest.raises(EnvironmentFault) as exc:
        client.handshake()
    assert "protocol mismatch" in str(exc.value)
    client.close()
    fake.close()


def test_event_push_folds_into_timeline_and_subscribers():
    client, fake = _connect()
    client.handshake()
    seen: list[GuestEvent] = []
    client.subscribe(seen.append)
    fake.push("tree_changed", data={"labels": 5})
    snapshot = client.wait_for(parse("event(kind='tree_changed', data.labels > 0)"), budget=2.0)
    tree = snapshot.tree("key")
    assert tree is not None and tree.labels == 5
    assert [event.kind for event in seen] == ["tree_changed"]
    assert client.last_seq == 1
    client.close()
    fake.close()


def test_wait_for_timeout_is_classified_with_the_predicate():
    client, fake = _connect()
    client.handshake()
    with pytest.raises(EnvironmentFault) as exc:
        client.wait_for(parse("event(kind='never')"), budget=0.2)
    assert "never" in exc.value.diagnosis
    client.close()
    fake.close()


def test_launch_returns_after_process_started():
    client, fake = _connect()
    client.handshake()
    snapshot = client.launch("com.evilcorp.ios", budget=2.0)
    assert snapshot.process.alive is True
    assert snapshot.process.pid == 4242
    client.close()
    fake.close()


def test_converge_maps_a_settled_response():
    client, fake = _connect()
    client.handshake()
    assert isinstance(client.converge(budget=1.0), Converged)
    client.close()
    fake.close()


def test_act_verifies_expect_over_pushed_events():
    client, fake = _connect()
    client.handshake()

    def on_act(params: dict[str, Any], rid: int) -> None:
        fake.push("tree_changed", data={"labels": 3})
        fake.send(response_ok(rid, {"ok": True}))

    fake.on["act"] = on_act
    action = Action("tap", target="Login", expect=parse("event(kind='tree_changed')"), budget=2.0)
    result = client.act(action)
    assert result.ok is True
    client.close()
    fake.close()


def test_act_fails_when_expect_never_holds():
    client, fake = _connect()
    client.handshake()
    action = Action("tap", target="Login", expect=parse("event(kind='never')"), budget=0.2)
    result = client.act(action)
    assert result.ok is False
    assert "never" in result.reason
    client.close()
    fake.close()


def test_read_returns_the_result():
    client, fake = _connect()
    client.handshake()
    assert client.read({"kind": "keychain"})["value"] == 7
    client.close()
    fake.close()


def test_classified_error_on_read():
    client, fake = _connect()
    client.handshake()
    fake.on["read"] = lambda params, rid: fake.send(response_error(rid, Fault.TARGET, "boom"))
    with pytest.raises(TargetFault):
        client.read({"kind": "keychain"})
    client.close()
    fake.close()


def test_peer_eof_wedges_pending_and_flags_wedged():
    client, fake = _connect()
    client.handshake()
    fake.close()
    with pytest.raises(EnvironmentFault):
        client.ping()
    assert client.wedged is True
    client.close()


def test_subscriber_exception_does_not_wedge_the_link():
    client, fake = _connect()
    client.handshake()

    def boom(event: GuestEvent) -> None:
        raise RuntimeError("subscriber bug")

    client.subscribe(boom)
    fake.push("log", data={"line": "x"})
    client.wait_for(parse("event(kind='log')"), budget=2.0)
    assert client.wedged is False
    client.close()
    fake.close()
