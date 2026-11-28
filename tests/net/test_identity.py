import dokimos.net.addon_script as addon
from dokimos.net.process import local_identity


def test_identity_constant_matches_file_hash():
    import hashlib
    from pathlib import Path

    expect = hashlib.sha256(Path(addon.__file__).read_bytes()).hexdigest()[:16]
    assert expect == addon.IDENTITY
    assert expect == local_identity()


def test_health_payload_contains_identity():
    from dokimos.net.control import ControlServer
    from dokimos.net.store import FlowStore, RuleBook

    server = ControlServer(FlowStore(), RuleBook(), port=0, identity="abcd1234")
    import json
    import urllib.request

    server.start()
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{server.actual_port}/health", timeout=2
        ) as resp:
            payload = json.loads(resp.read())
        assert payload["identity"] == "abcd1234"
    finally:
        server.shutdown()
