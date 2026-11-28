import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager

import pytest

from dokimos.net.control import ControlServer, MitmController
from dokimos.net.store import FlowStore, RuleBook


@contextmanager
def running_server():
    store, rules = FlowStore(), RuleBook()
    server = ControlServer(store, rules, port=0)  # port 0 = ephemeral
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    server.start_in_thread = thread
    thread.start()
    try:
        yield store, rules, f"http://127.0.0.1:{server.actual_port}"
    finally:
        server.shutdown()


def test_health_flows_and_mocks_over_http():
    with running_server() as (store, rules, base):
        store.add(
            {
                "id": "1",
                "ts": 1.0,
                "host": "h",
                "path": "/p",
                "method": "GET",
                "status": 200,
                "bytes": 1,
            }
        )
        ctl = MitmController(base)
        assert ctl.health()["status"] == "ok"
        assert ctl.flows(host="h")[0]["path"] == "/p"
        mock = ctl.add_mock(pattern="*x*", status=201, body="{}")
        assert mock["id"]
        assert any(m["pattern"] == "*x*" for m in ctl.health()["mocks"])


def test_wait_for_host_times_out_cleanly():
    with running_server() as (_, _, base):
        ctl = MitmController(base)
        assert ctl.wait_for_host("never.example.com", timeout=0.3) is False


def test_capture_handle_roundtrip():
    with running_server() as (store, _, base):
        ctl = MitmController(base)
        with ctl.capture("canary") as handle:
            store.add(
                {
                    "id": "2",
                    "ts": 2.0,
                    "host": "c",
                    "path": "/",
                    "method": "GET",
                    "status": 200,
                    "bytes": 1,
                }
            )
        assert handle.flows()[0]["capture"] == "canary"


def _post_raw(base: str, path: str, raw: bytes):
    req = urllib.request.Request(
        base + path,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return urllib.request.urlopen(req, timeout=5)


def _assert_http_400(exc: urllib.error.HTTPError) -> None:
    assert exc.code == 400
    assert "error" in json.loads(exc.read())


def test_malformed_json_body_returns_400_and_server_survives():
    with running_server() as (_, _, base):
        with pytest.raises(urllib.error.HTTPError) as exc:
            _post_raw(base, "/mocks", b"{not json")
        _assert_http_400(exc.value)
        assert MitmController(base).health()["status"] == "ok"


def test_post_mocks_without_pattern_returns_400_and_server_survives():
    with running_server() as (_, _, base):
        with pytest.raises(urllib.error.HTTPError) as exc:
            _post_raw(base, "/mocks", json.dumps({"status": 200}).encode())
        _assert_http_400(exc.value)
        assert MitmController(base).health()["status"] == "ok"


def test_post_mocks_non_integer_status_returns_400_and_server_survives():
    with running_server() as (_, _, base):
        with pytest.raises(urllib.error.HTTPError) as exc:
            _post_raw(base, "/mocks", json.dumps({"pattern": "*x*", "status": "two"}).encode())
        _assert_http_400(exc.value)
        assert MitmController(base).health()["status"] == "ok"


def test_non_integer_limit_returns_400_and_server_survives():
    with running_server() as (_, _, base):
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{base}/flows?limit=abc", timeout=5)
        _assert_http_400(exc.value)
        assert MitmController(base).health()["status"] == "ok"
