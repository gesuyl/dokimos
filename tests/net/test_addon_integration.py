import os
import socket
import subprocess
import sys
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from dokimos.net.control import MitmController
from dokimos.net.store import unique_flows

LOOPBACK = "127.0.0.1"
ADDON = Path(__file__).resolve().parents[2] / "dokimos/net/addon_script.py"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in {"/mock", "/failed"}:
            # Close after receiving the request so the proxy sees a failed response.
            self.close_connection = True
            return
        body = b"origin-payload"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _wait_for_addon(
    proc: subprocess.Popen, ctl: MitmController, listen_port: int, log_path: Path
) -> None:
    deadline = time.monotonic() + 30
    last_error = None
    waiting_for = "control API"
    while proc.poll() is None and time.monotonic() < deadline:
        try:
            waiting_for = "control API"
            ctl.health()
            waiting_for = "proxy listener"
            with socket.create_connection((LOOPBACK, listen_port), timeout=0.5):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)

    output = log_path.read_text(errors="replace")[-8000:].strip()
    pytest.fail(
        f"mitmdump did not become ready at the {waiting_for} (exit code: {proc.poll()}, "
        f"last probe: {last_error}).\n{output or 'No subprocess output.'}"
    )


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    scratch = tmp_path_factory.mktemp("mitmdump")
    log_path = scratch / "startup.log"
    with HTTPServer((LOOPBACK, 0), Origin) as origin, log_path.open("wb") as log:
        with socket.socket() as proxy, socket.socket() as control:
            proxy.bind((LOOPBACK, 0))
            control.bind((LOOPBACK, 0))
            listen_port = proxy.getsockname()[1]
            control_port = control.getsockname()[1]

        worker = threading.Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            with subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    "import faulthandler, runpy, sys; "
                    "faulthandler.dump_traceback_later(20); "
                    "runpy.run_path(sys.argv.pop(1), run_name='__main__')",
                    str(Path(sys.executable).with_name("mitmdump")),
                    "-s",
                    str(ADDON),
                    "--listen-host",
                    LOOPBACK,
                    "--listen-port",
                    str(listen_port),
                    "--set",
                    f"confdir={scratch / 'config'}",
                    "--set",
                    "connection_strategy=lazy",
                ],
                env={**os.environ, "DOKIMOS_CONTROL_PORT": str(control_port)},
                stdout=log,
                stderr=subprocess.STDOUT,
            ) as proc:
                try:
                    ctl = MitmController(f"http://{LOOPBACK}:{control_port}", timeout=1)
                    _wait_for_addon(proc, ctl, listen_port, log_path)
                    yield ctl, listen_port, origin.server_port
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
        finally:
            origin.shutdown()
            worker.join()


def _get_through_proxy(listen_port: int, url: str) -> tuple[int, bytes]:
    conn = HTTPConnection(LOOPBACK, listen_port, timeout=10)
    try:
        # Absolute-form requests go through the proxy even for a loopback origin.
        conn.request("GET", url)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def test_flows_and_mocks_end_to_end(stack):
    ctl, listen_port, origin_port = stack
    with ctl.capture("origin") as capture:
        response = _get_through_proxy(listen_port, f"http://{LOOPBACK}:{origin_port}/")
    assert response == (200, b"origin-payload")
    assert any(flow["host"] == LOOPBACK and flow["path"] == "/" for flow in capture.flows())
    requests = unique_flows(capture.flows())
    assert len(requests) == 1
    assert requests[0]["status"] == 200
    assert requests[0]["bytes"] == len(response[1])

    url = f"http://{LOOPBACK}:{origin_port}/mock"
    ctl.add_mock(pattern=url, status=418, body='{"mocked":true}')
    with ctl.capture("mock") as capture:
        response = _get_through_proxy(listen_port, url)
    assert response == (418, b'{"mocked":true}')
    assert any(flow["host"] == LOOPBACK and flow["path"] == "/mock" for flow in capture.flows())


def test_failed_flows_are_recorded(stack):
    ctl, listen_port, origin_port = stack
    with ctl.capture("failed upstream") as capture:
        status, _ = _get_through_proxy(listen_port, f"http://{LOOPBACK}:{origin_port}/failed")
    assert status == 502
    assert any(flow["host"] == LOOPBACK and flow["path"] == "/failed" for flow in capture.flows())
    assert len(unique_flows(capture.flows())) == 1
