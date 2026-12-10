"""Test-process environment shared by every suite.

`dokimos.net.addon_script` binds its control API at import time on
DOKIMOS_CONTROL_PORT (default 8797). On a machine with a live mitmdump left
over from a real run, that port is taken and the mere import fails with
EADDRINUSE — a machine-state dependency, not a code defect. Pin the addon to
an ephemeral port for the test process so the suite stays hermetic either way.
"""

import os
import socket


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


os.environ.setdefault("DOKIMOS_CONTROL_PORT", str(_free_port()))
