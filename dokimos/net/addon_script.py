"""mitmdump entry: `mitmdump -s dokimos/net/addon_script.py`.

Env: DOKIMOS_CONTROL_PORT (default 8797). Starts the control API thread and
registers the addon. Kept import-light so mitmdump loads it fast.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from mitmproxy import http

from dokimos.net.control import ControlServer
from dokimos.net.store import FlowStore, RuleBook, summarize

# Identity of THIS addon script: an adopted mitmdump keeps running the addon it
# was spawned with, so /health reports the hash and the host side compares it
# against the on-disk script to decide adopt vs respawn (dokimos.net.process).
IDENTITY: str = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]

_store = FlowStore()
_rules = RuleBook()
_server = ControlServer(
    _store,
    _rules,
    port=int(os.environ.get("DOKIMOS_CONTROL_PORT", "8797")),
    identity=IDENTITY,
)
_server.start()


class DokimosAddon:
    def request(self, flow: http.HTTPFlow) -> None:
        # Capture upstream failures at request time because they never reach the response hook.
        _store.add(summarize(flow))
        rule = _rules.match(flow.request.pretty_url)
        if rule is not None:
            flow.response = http.Response.make(
                rule.status,
                rule.body.encode(),
                {"Content-Type": rule.content_type},
            )

    def response(self, flow: http.HTTPFlow) -> None:
        # Record the same native flow ID with response metadata attached.
        _store.add(summarize(flow))


addons = [DokimosAddon()]
