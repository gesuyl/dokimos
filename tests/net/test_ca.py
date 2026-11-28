import base64
import hashlib
from pathlib import Path

from dokimos.net.ca import ca_fingerprint, ensure_confdir


def _write_ca(directory: Path, name: str = "mitmproxy-ca-cert.pem") -> Path:
    der = b"\x30\x82\x01fake-der-bytes"
    pem = directory / name
    pem.write_text(
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der).decode()
        + "-----END CERTIFICATE-----\n"
    )
    return pem


def test_ca_fingerprint_is_sha256_of_der(tmp_path):
    pem = _write_ca(tmp_path)
    der = base64.b64decode("".join(pem.read_text().splitlines()[1:-1]))
    assert ca_fingerprint(pem) == f"sha256:{hashlib.sha256(der).hexdigest()}"


def test_ensure_confdir_migrates_the_ambient_ca_once(tmp_path, monkeypatch):
    # The ambient dir is where _ambient_dir() points under the patched home —
    # Path.home() is resolved at CALL time inside ca.py, so the patch lands.
    ambient = tmp_path / ".mitmproxy"
    ambient.mkdir()
    for name in (
        "mitmproxy-ca.pem",
        "mitmproxy-ca-cert.pem",
        "mitmproxy-ca-cert.cer",
        "mitmproxy-ca-cert.p12",
    ):
        (ambient / name).write_bytes(b"x")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    confdir = tmp_path / "state" / "mitm"
    ensure_confdir(confdir)
    assert (confdir / "mitmproxy-ca-cert.pem").read_bytes() == b"x"
    assert (confdir / "mitmproxy-ca-cert.p12").exists()
    # idempotent: a second call must not touch an existing CA
    (confdir / "mitmproxy-ca-cert.pem").write_bytes(b"y")
    ensure_confdir(confdir)
    assert (confdir / "mitmproxy-ca-cert.pem").read_bytes() == b"y"


def test_ensure_confdir_empty_confdir_without_ambient_stays_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)  # no ambient dir at all
    confdir = tmp_path / "state" / "mitm"
    ensure_confdir(confdir)
    assert not (confdir / "mitmproxy-ca-cert.pem").exists()
