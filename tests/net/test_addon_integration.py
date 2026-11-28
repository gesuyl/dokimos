import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dokimos.net.control import MitmController

# origin.localhost resolves to loopback on macOS (RFC 6761-ish mDNSResponder
# behavior), so mitmdump can actually proxy a real request to the local origin.
# The mock host deliberately does NOT resolve: a 418 from it proves the rule
# intercepted before any network I/O.
ORIGIN_HOST = "origin.localhost"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"origin-payload"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def stack():
    origin_port, listen_port, control_port = _free_port(), _free_port(), _free_port()
    origin = HTTPServer(("127.0.0.1", origin_port), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    env = {
        **os.environ,
        "DOKIMOS_CONTROL_PORT": str(control_port),
        "DOKIMOS_PROXY_PORT": str(listen_port),
    }
    proc = subprocess.Popen(
        [
            "uv",
            "run",
            "mitmdump",
            "-s",
            "dokimos/net/addon_script.py",
            "--listen-port",
            str(listen_port),
            "--set",
            "connection_strategy=lazy",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    ctl = MitmController(f"http://127.0.0.1:{control_port}")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            ctl.health()
            break
        except Exception:
            time.sleep(0.3)
    else:
        proc.kill()
        pytest.fail("addon control API never came up")

    proxy_handler = urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{listen_port}"})
    opener = urllib.request.build_opener(proxy_handler)
    yield ctl, opener, origin_port
    proc.terminate()
    origin.shutdown()


def test_flows_and_mocks_end_to_end(stack):
    ctl, opener, origin_port = stack
    opener.open(f"http://{ORIGIN_HOST}:{origin_port}/", timeout=10).read()
    assert ctl.wait_for_host(ORIGIN_HOST, timeout=10) is True

    ctl.add_mock(pattern="*mocked.example.test*", status=418, body='{"mocked":true}')
    with pytest.raises(urllib.error.HTTPError) as exc:
        opener.open("http://mocked.example.test/x", timeout=10)
    assert exc.value.code == 418
    assert ctl.wait_for_host("mocked.example.test", timeout=10) is True


def test_failed_flows_are_recorded(stack):
    import urllib.error

    ctl, opener, _ = stack
    with pytest.raises(urllib.error.HTTPError):
        opener.open("http://never-resolves.dokimos.test/x", timeout=15)
    assert ctl.wait_for_host("never-resolves.dokimos.test", timeout=10) is True
