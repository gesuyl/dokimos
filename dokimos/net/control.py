"""Expose the local mitmproxy control API and its client."""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from dokimos.net.store import FlowStore, RuleBook


class _Handler(BaseHTTPRequestHandler):
    store: FlowStore
    rules: RuleBook
    identity: str

    def log_message(self, *args: Any) -> None:
        pass

    def _json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        url = urlparse(self.path)
        if url.path == "/health":
            mocks = [r.__dict__ for r in self.rules.all()]
            self._json(200, {"status": "ok", "mocks": mocks, "identity": self.identity})
        elif url.path == "/flows":
            qs = parse_qs(url.query)
            host = qs.get("host", [None])[0]
            try:
                limit = int(qs.get("limit", ["200"])[0])
            except ValueError:
                self._json(400, {"error": f"limit must be an integer: {qs.get('limit')}"})
                return
            self._json(200, self.store.query(host=host, limit=limit))
        elif url.path == "/mocks":
            self._json(200, [r.__dict__ for r in self.rules.all()])
        else:
            self._json(404, {"error": "not found"})

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(payload, dict):
            raise ValueError("body must be a JSON object")
        return payload

    def do_POST(self) -> None:
        url = urlparse(self.path)
        try:
            payload = self._read_json()
        except ValueError as exc:  # JSONDecodeError and bad Content-Length included
            self._json(400, {"error": f"invalid request body: {exc}"})
            return
        if url.path == "/captures":
            token = self.store.capture_start(str(payload.get("label", "capture")))
            self._json(200, {"token": token})
        elif url.path.startswith("/captures/") and url.path.endswith("/stop"):
            token = url.path.split("/")[2]
            self._json(200, self.store.capture_stop(token))
        elif url.path == "/mocks":
            if "pattern" not in payload:
                self._json(400, {"error": "missing required field: pattern"})
                return
            try:
                status = int(payload.get("status", 200))
            except (TypeError, ValueError):
                self._json(400, {"error": f"status must be an integer: {payload.get('status')!r}"})
                return
            rule = self.rules.add_mock(
                pattern=str(payload["pattern"]),
                status=status,
                body=str(payload.get("body", "")),
                content_type=str(payload.get("content_type", "application/json")),
                once=bool(payload.get("once", False)),
            )
            self._json(200, rule.__dict__)
        else:
            self._json(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        url = urlparse(self.path)
        if url.path.startswith("/mocks/"):
            self._json(200, {"removed": self.rules.remove(url.path.split("/")[2])})
        else:
            self._json(404, {"error": "not found"})


class _ControlHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        # The local API has no use for a reverse DNS lookup during startup.
        TCPServer.server_bind(self)
        host, self.server_port = self.server_address[:2]
        self.server_name = str(host)


class ControlServer:
    def __init__(
        self,
        store: FlowStore,
        rules: RuleBook,
        port: int,
        host: str = "127.0.0.1",
        identity: str = "",
    ) -> None:
        handler = type(
            "BoundHandler", (_Handler,), {"store": store, "rules": rules, "identity": identity}
        )
        self._httpd = _ControlHTTPServer((host, port), handler)
        self.actual_port: int = self._httpd.server_address[1]
        self._thread: threading.Thread | None = None

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def start(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class CaptureHandle:
    def __init__(self, controller: MitmController, label: str) -> None:
        self._ctl = controller
        self._label = label
        self._token: str | None = None
        self._flows: list[dict] = []

    def __enter__(self) -> CaptureHandle:
        self._token = self._ctl._post_json("/captures", {"label": self._label})["token"]
        return self

    def __exit__(self, *exc: object) -> None:
        if self._token is not None:
            self._flows = self._ctl._post_json(f"/captures/{self._token}/stop", {})

    def flows(self) -> list[dict]:
        return self._flows


class MitmController:
    def __init__(self, base_url: str = "http://127.0.0.1:8797", timeout: float = 10.0) -> None:
        self._base = base_url
        self._timeout = timeout
        self._open: Callable[..., Any] = urllib.request.urlopen
        if urlparse(base_url).hostname in {"127.0.0.1", "::1", "localhost"}:
            self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def health(self) -> dict:
        return self._get_json("/health")

    def identity(self) -> str | None:
        """Addon-script identity of the running mitmdump, or None when it
        predates the identity probe (unknown lineage)."""
        return self.health().get("identity")

    def flows(self, host: str | None = None, limit: int = 200) -> list[dict]:
        qs = f"?host={host}&limit={limit}" if host else f"?limit={limit}"
        return self._get_json(f"/flows{qs}")

    def capture(self, label: str) -> CaptureHandle:
        return CaptureHandle(self, label)

    def add_mock(
        self,
        pattern: str,
        status: int,
        body: str,
        content_type: str = "application/json",
        once: bool = False,
    ) -> dict:
        return self._post_json(
            "/mocks",
            {
                "pattern": pattern,
                "status": status,
                "body": body,
                "content_type": content_type,
                "once": once,
            },
        )

    def wait_for_host(self, host: str, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(host in f.get("host", "") for f in self.flows(host=host, limit=50)):
                return True
            time.sleep(0.5)
        return False

    def _get_json(self, path: str) -> Any:
        with self._open(self._base + path, timeout=self._timeout) as resp:
            return json.loads(resp.read())

    def _post_json(self, path: str, payload: dict) -> Any:
        req = urllib.request.Request(
            self._base + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._open(req, timeout=self._timeout) as resp:
            return json.loads(resp.read())
