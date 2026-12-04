import base64
import plistlib
import sqlite3
from urllib.parse import urlsplit
from uuid import UUID

import pytest

import dokimos.net.guest_proxy as guest_proxy
from dokimos.net.ca import ca_fingerprint
from dokimos.net.control import MitmController
from dokimos.net.guest_proxy import (
    CANARY_HOST,
    _summarize_system_profile,
    configure_guest_trust,
    inject_proxy,
    prepare_guest_network,
    read_profile_state,
    verify_traffic_canary,
)
from dokimos.net.store import FlowStore

KEYCHAIN_DB = "/var/Keychains/keychain-2.db"


def fake_ca_pem(path) -> None:
    """A CA pem whose body is real base64 DER — ca_fingerprint must work."""
    der = b"\x30\x82\x01fake-der-bytes"
    path.write_text(
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der).decode()
        + "-----END CERTIFICATE-----\n"
    )


def base_plist() -> bytes:
    return plistlib.dumps(
        {
            "NetworkServices": {
                "svc-active": {"IPv4": {"Router": "192.168.64.1"}, "DNS": {}},
                "svc-inactive": {"IPv4": {}, "DNS": {}},
            }
        }
    )


def test_inject_proxy_sets_every_service_router_or_not():
    out = plistlib.loads(inject_proxy(base_plist(), "192.168.64.1", 8080))
    for name, service in out["NetworkServices"].items():
        proxies = service["Proxies"]
        assert proxies["HTTPEnable"] == 1, name
        assert proxies["HTTPProxy"] == "192.168.64.1", name
        assert proxies["HTTPPort"] == 8080, name
        assert proxies["HTTPSEnable"] == 1, name


def test_inject_proxy_is_idempotent():
    once = inject_proxy(base_plist(), "192.168.64.1", 8080)
    twice = inject_proxy(once, "192.168.64.1", 8080)
    assert once == twice


def test_configure_roundtrip_with_fake_ssh():
    import dokimos.net.guest_proxy as gp

    remote_blob = {"plist": base_plist()}
    commands = []

    class FakeSsh:
        def get_file(self, remote, local):
            local.write_bytes(remote_blob["plist"])

        def put_file(self, local, remote):
            remote_blob["plist"] = local.read_bytes()

        def run(self, cmd, timeout=None):
            commands.append(cmd)
            return 0, "", ""

    gp.configure_guest_proxy(FakeSsh(), "192.168.64.1", 8080)
    assert any(c.strip() == "killall configd" for c in commands), commands
    out = plistlib.loads(remote_blob["plist"])
    assert out["NetworkServices"]["svc-active"]["Proxies"]["HTTPPort"] == 8080


class CanaryCtl(MitmController):
    def __init__(self):
        self.store = FlowStore()

    def _post_json(self, path, payload):
        if path == "/captures":
            return {"token": self.store.capture_start(payload["label"])}
        assert path.endswith("/stop")
        return self.store.capture_stop(path.split("/")[2])

    def flows(self, host=None, limit=200):
        return self.store.query(host=host, limit=limit)


def canary_path(command: str) -> str | None:
    url = next(
        (part for part in command.split() if part.startswith(f"http://{CANARY_HOST}/")), None
    )
    return urlsplit(url).path if url else None


@pytest.mark.parametrize(
    ("observation", "expected"),
    [("stale", False), ("other path", False), ("other host", False), ("current", True)],
)
def test_traffic_canary_requires_the_current_proxy_observation(monkeypatch, observation, expected):
    nonce = UUID(int=42)
    monkeypatch.setattr(guest_proxy, "uuid4", lambda: nonce)
    ctl = CanaryCtl()
    expected_path = f"/ping/{nonce.hex}"
    ctl.store.add({"host": CANARY_HOST, "path": expected_path})

    class FakeSsh:
        def run(self, cmd, timeout=None):
            assert "-x http://192.168.64.1:8080" in cmd
            probe_path = canary_path(cmd)
            assert probe_path == expected_path
            if observation != "stale":
                host = f"{CANARY_HOST}.example" if observation == "other host" else CANARY_HOST
                path = f"{probe_path}/other" if observation == "other path" else probe_path
                ctl.store.add({"host": host, "path": path})
            return 28, "", ""

    assert (
        verify_traffic_canary(FakeSsh(), ctl, proxy_host="192.168.64.1", proxy_port=8080)
        is expected
    )


class TrustSsh:
    """Fake capturing the trust flow: marker check, CA upload, verify curl."""

    def __init__(self, curl_code: str = "200"):
        self.commands: list[str] = []
        self.uploads: list[tuple[str, str]] = []
        self._curl_code = curl_code

    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        if "grep -c" in cmd:
            return 0, "0\n", ""  # marker not present yet
        if cmd.startswith("curl"):
            return 0, self._curl_code + "\n", ""
        return 0, "", ""

    def put_file(self, local, remote):
        self.uploads.append((str(local), remote))


class TrustCtl:
    def __init__(self, https_flow: bool = True):
        self._https_flow = https_flow

    def flows(self, host=None, limit=200):
        if self._https_flow:
            return [{"host": "example.com", "scheme": "https", "status": 200}]
        return []


def test_configure_guest_trust_appends_ca_and_verifies_end_to_end(tmp_path):
    ca = tmp_path / "ca.pem"
    fake_ca_pem(ca)
    ssh = TrustSsh()

    outcome = configure_guest_trust(
        ssh, TrustCtl(), ca_pem=ca, proxy_host="192.168.64.1", proxy_port=8080
    )

    assert outcome.cli_trust is True
    assert outcome.cli_verified is True
    # the CA was streamed to the guest and appended to the OpenSSL bundle
    assert ssh.uploads == [(str(ca), "/tmp/dokimos-mitm-ca.pem")]
    append = next(c for c in ssh.commands if "cert.pem" in c and "cat" in c)
    assert "/var/jb/etc/ssl/cert.pem" in append
    # the proof is the curl THROUGH the proxy with an https target
    verify = next(c for c in ssh.commands if c.startswith("curl"))
    assert "-x http://192.168.64.1:8080" in verify and "https://example.com" in verify
    assert outcome.ca_fingerprint == ca_fingerprint(ca)
    assert outcome.ca_fingerprint.startswith("sha256:")
    # the system-profile side is honestly unread in this step — no hardcoded
    # "skipped" claim (the old string is deleted); prepare_guest_network
    # derives it from read_profile_state.
    assert "unread" in outcome.system_profile
    assert "skipped" not in outcome.system_profile


def test_configure_guest_trust_no_https_flow_is_not_verified(tmp_path):
    """The 200 alone is not the proof — the request-hook flow record with
    scheme https is; without it cli_verified must be False (never implied)."""
    ca = tmp_path / "ca.pem"
    fake_ca_pem(ca)
    outcome = configure_guest_trust(
        TrustSsh(),
        TrustCtl(https_flow=False),
        ca_pem=ca,
        proxy_host="192.168.64.1",
        proxy_port=8080,
    )
    assert outcome.cli_trust is True
    assert outcome.cli_verified is False


def test_configure_guest_trust_non_200_is_not_verified(tmp_path):
    ca = tmp_path / "ca.pem"
    fake_ca_pem(ca)
    outcome = configure_guest_trust(
        TrustSsh(curl_code="000"),
        TrustCtl(),
        ca_pem=ca,
        proxy_host="192.168.64.1",
        proxy_port=8080,
    )
    assert outcome.cli_verified is False


def test_configure_guest_trust_is_idempotent(tmp_path):
    ca = tmp_path / "ca.pem"
    fake_ca_pem(ca)

    class MarkedSsh(TrustSsh):
        def run(self, cmd, timeout=None):
            self.commands.append(cmd)
            if "grep -c" in cmd:
                return 0, "1\n", ""  # marker already present
            return 0, "200\n", ""

    marked = MarkedSsh()
    configure_guest_trust(marked, TrustCtl(), ca_pem=ca, proxy_host="h", proxy_port=8080)
    assert marked.uploads == [], "an already-marked bundle must not grow per run"


def make_keychain_db(path, cert_rows: int = 1) -> None:
    """A host-side keychain-2.db stand-in with the doc's cert-table shape."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE cert (ctyp INTEGER, cenc INTEGER, persistref BLOB, sha1 BLOB)")
        for i in range(cert_rows):
            con.execute("INSERT INTO cert VALUES (3, 3, ?, ?)", (bytes([i]), b"\xab" * 20))
        con.commit()
    finally:
        con.close()


class KeychainSsh:
    """Fake answering only the keychain pull (read_profile_state's probe)."""

    def __init__(self, cert_rows: int = 1, fail: bool = False):
        self._rows = cert_rows
        self._fail = fail

    def get_file(self, remote, local, timeout=None):
        assert remote == KEYCHAIN_DB, f"unexpected pull: {remote}"
        if self._fail:
            raise RuntimeError("pull timed out")
        make_keychain_db(local, self._rows)


def test_read_profile_state_cert_row_means_profile_present():
    """A keychain cert row IS the profile-installed CA (linked to
    the profile stub's PERSISTENT_REF) — presence reads 'yes'."""
    state = read_profile_state(KeychainSsh(cert_rows=1))
    assert state["profile"] == "yes"


def test_read_profile_state_no_cert_row_means_no():
    state = read_profile_state(KeychainSsh(cert_rows=0))
    assert state["profile"] == "no"


def test_read_profile_state_toggle_and_ca_identity_are_honestly_unread():
    """NO static toggle read exists and NO static which-CA read exists on this
    build (keychain rows cenc=3 encrypted) — those must report `unread:` with
    the doc's reason, never a guessed yes/no."""
    state = read_profile_state(KeychainSsh())
    assert state["trust_toggle"].startswith("unread:")
    assert state["ca_identity"].startswith("unread:")


def test_read_profile_state_never_raises_on_failure():
    state = read_profile_state(KeychainSsh(fail=True))
    assert state["profile"].startswith("unread:")
    assert "pull timed out" in state["profile"]


class PrepSsh:
    """Fake for the full prep flow: prefs roundtrip, bundle append, trust
    curl, canary curl, keychain pull — every action logged in order."""

    def __init__(self, *, curl_code: str = "200"):
        self.log: list[str] = []
        self._curl_code = curl_code
        self.controller = PrepCtl()

    def run(self, cmd, timeout=None):
        self.log.append(f"run {cmd}")
        if "grep -c" in cmd:
            return 0, "0\n", ""  # marker not present yet
        if cmd.startswith("curl"):
            if (path := canary_path(cmd)) is not None:
                self.controller.store.add({"host": CANARY_HOST, "path": path})
            return 0, self._curl_code + "\n", ""
        return 0, "", ""

    def get_file(self, remote, local, timeout=None):
        self.log.append(f"get {remote}")
        if remote.endswith("preferences.plist"):
            local.write_bytes(plistlib.dumps({"NetworkServices": {}}))
        elif remote == KEYCHAIN_DB:
            make_keychain_db(local, cert_rows=1)
        else:
            raise AssertionError(f"unexpected pull: {remote}")

    def put_file(self, local, remote):
        self.log.append(f"put {remote}")


class PrepCtl(CanaryCtl):
    def flows(self, host=None, limit=200):
        return [{"host": "example.com", "scheme": "https", "status": 200}]


def test_prepare_guest_network_runs_steps_in_order_and_reports_verified_state(tmp_path):
    confdir = tmp_path / "mitm"
    confdir.mkdir()
    fake_ca_pem(confdir / "mitmproxy-ca-cert.pem")
    ssh = PrepSsh()

    outcome = prepare_guest_network(
        ssh, ssh.controller, proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )

    # order: proxy plist (+configd) -> trust bundle -> canary -> profile read
    def idx(predicate):
        return next(i for i, entry in enumerate(ssh.log) if predicate(entry))

    assert idx(lambda e: "killall configd" in e) < idx(lambda e: "grep -c" in e), (
        "trust must follow the proxy injection"
    )
    assert idx(lambda e: "grep -c" in e) < idx(lambda e: "canary.dokimos.test" in e), (
        "the canary must follow the trust step"
    )
    assert idx(lambda e: "canary.dokimos.test" in e) < idx(lambda e: e == f"get {KEYCHAIN_DB}"), (
        "the profile-state read is last"
    )
    assert outcome.cli_trust is True
    assert outcome.cli_verified is True
    assert outcome.canary is True
    assert outcome.ca_fingerprint == ca_fingerprint(confdir / "mitmproxy-ca-cert.pem")
    assert outcome.profile_state is not None and outcome.profile_state["profile"] == "yes"
    assert outcome.gui_probe is None  # not run here — the behavioral oracle is driven later
    assert outcome.errors is None
    # system_profile is DERIVED from the fields, one line, old-reader compatible
    assert "profile installed: yes" in outcome.system_profile
    assert outcome.ca_fingerprint in outcome.system_profile
    assert "\n" not in outcome.system_profile


def test_prepare_guest_network_degrades_every_step_failure_never_raises(tmp_path):
    """Env-honesty: each step's failure lands in errors with its reason; the
    callable returns an outcome instead of raising (the install path preserves
    its canary abort by CHECKING outcome.canary)."""

    class DeadSsh:
        def run(self, cmd, timeout=None):
            raise RuntimeError("guest ssh dead")

        def get_file(self, remote, local, timeout=None):
            raise RuntimeError("guest ssh dead")

        def put_file(self, local, remote):
            raise RuntimeError("guest ssh dead")

    confdir = tmp_path / "mitm"
    confdir.mkdir()
    fake_ca_pem(confdir / "mitmproxy-ca-cert.pem")

    outcome = prepare_guest_network(
        DeadSsh(), PrepCtl(), proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )

    assert outcome.errors is not None
    assert {"proxy", "trust", "canary"} <= set(outcome.errors)
    assert all("guest ssh dead" in reason for reason in outcome.errors.values())
    assert outcome.canary is False  # the install path aborts on this leg
    assert outcome.cli_trust is False and outcome.cli_verified is False
    assert outcome.profile_state is not None
    assert outcome.profile_state["profile"].startswith("unread:")
    assert outcome.ca_fingerprint is None
    assert "ca_fingerprint" in outcome.errors
    assert "guest ssh dead" in outcome.errors["ca_fingerprint"]


def test_prepare_guest_network_fingerprints_the_ca_once(tmp_path, monkeypatch):
    import dokimos.net.guest_proxy as gp

    confdir = tmp_path / "mitm"
    confdir.mkdir()
    fake_ca_pem(confdir / "mitmproxy-ca-cert.pem")
    calls = {"n": 0}
    real = gp.ca_fingerprint

    def counting(pem):
        calls["n"] += 1
        return real(pem)

    monkeypatch.setattr(gp, "ca_fingerprint", counting)
    ssh = PrepSsh()
    outcome = gp.prepare_guest_network(
        ssh, ssh.controller, proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )
    assert calls["n"] == 1
    assert outcome.ca_fingerprint == real(confdir / "mitmproxy-ca-cert.pem")


def test_prepare_guest_network_missing_ca_lands_in_errors_not_a_raise(tmp_path, monkeypatch):
    """Adopt-only machine, no ambient CA either: the confdir stays empty, the
    fingerprint read fails — recorded, never raised, never guessed."""
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)  # no ambient .mitmproxy
    confdir = tmp_path / "mitm"

    ssh = PrepSsh()
    outcome = prepare_guest_network(
        ssh, ssh.controller, proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )

    assert outcome.ca_fingerprint is None
    assert outcome.errors is not None and "ca_fingerprint" in outcome.errors
    assert "fingerprint unread" in outcome.system_profile


def test_prepare_guest_network_ensures_confdir_before_reading_the_ca(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".mitmproxy").mkdir(parents=True)
    fake_ca_pem(home / ".mitmproxy" / "mitmproxy-ca-cert.pem")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    confdir = home / ".dokimos" / "mitm"  # empty: adopt-only machine

    ssh = PrepSsh()
    outcome = prepare_guest_network(
        ssh, ssh.controller, proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )

    assert (confdir / "mitmproxy-ca-cert.pem").is_file(), "ambient CA migrated once"
    assert outcome.ca_fingerprint == ca_fingerprint(home / ".mitmproxy" / "mitmproxy-ca-cert.pem")
    assert outcome.errors is None or "ca_fingerprint" not in (outcome.errors or {})


def test_summarize_system_profile_is_one_derived_line():
    """Old trust.json readers keep working: system_profile folds
    profile_state + the CA comparison + the gui verdict into one line."""
    state = {
        "profile": "yes",
        "trust_toggle": "unread: no static read on this build",
        "ca_identity": "unread: keychain rows encrypted (cenc=3)",
    }
    line = _summarize_system_profile(state, "sha256:ab", None)
    assert "profile installed: yes" in line
    assert "trust toggle unread: no static read on this build" in line
    assert "sha256:ab" in line
    assert "not run" in line  # gui_probe None is explicit, never silent
    assert "\n" not in line

    fail = _summarize_system_profile({"profile": "no"}, None, "fail: no https flow")
    assert "profile installed: no" in fail
    assert "fingerprint unread" in fail
    assert "fail: no https flow" in fail

    passed = _summarize_system_profile({"profile": "yes"}, "sha256:ab", "pass")
    assert "pass" in passed


def test_fill_gui_probe_sets_verdict_and_rederives_system_profile():
    """The drive consumer's update path: the structured verdict is set AND the
    derived system_profile line is recomputed so the one-line summary never
    contradicts the field it summarizes; the input outcome (frozen) is
    untouched."""
    from dokimos.net.guest_proxy import TrustOutcome, fill_gui_probe

    outcome = TrustOutcome(
        cli_trust=True,
        cli_verified=True,
        system_profile="profile installed: yes; served CA sha256:ab",
        canary=True,
        ca_fingerprint="sha256:ab",
        profile_state={"profile": "yes"},
        gui_probe=None,
    )
    filled = fill_gui_probe(outcome, "pass")
    assert filled.gui_probe == "pass"
    assert "GUI trust probe: pass" in filled.system_profile
    assert "not run" not in filled.system_profile, "the stale pre-fill line must not survive"
    # frozen input: the original outcome is untouched
    assert outcome.gui_probe is None
    assert outcome.system_profile == "profile installed: yes; served CA sha256:ab"

    failed = fill_gui_probe(outcome, "fail: no decrypted app https in the drive window")
    assert failed.gui_probe == "fail: no decrypted app https in the drive window"
    assert "fail: no decrypted app https in the drive window" in failed.system_profile


@pytest.mark.parametrize(
    ("case", "restarts", "reads"),
    [
        ("confirmed", 0, 1),
        ("scoped", 0, 1),
        ("stale", 1, 1),
        ("scoped override", 1, 1),
        ("pac override", 1, 1),
        ("unknown", 1, 1),
        ("error", 1, 1),
        ("changed", 1, 0),
    ],
)
def test_configure_guest_proxy_requires_matching_active_settings(case, restarts, reads):
    from dokimos.net.guest_proxy import configure_guest_proxy

    host, port = "192.168.64.1", 8080
    configured = inject_proxy(base_plist(), host, port)
    target = plistlib.loads(configured)["NetworkServices"]["svc-active"]["Proxies"]
    writes = []
    commands = []
    observed = []

    class FakeSsh:
        def get_file(self, remote, local):
            local.write_bytes(base_plist() if case == "changed" else configured)

        def put_file(self, local, remote):
            writes.append(local.read_bytes())

        def run(self, cmd, timeout=None):
            commands.append(cmd)
            return 0, "", ""

    def active_proxy():
        observed.append(True)
        match case:
            case "stale":
                return {**target, "HTTPSPort": port + 1}
            case "scoped":
                return {**target, "__SCOPED__": {"en0": target}}
            case "scoped override":
                return {**target, "__SCOPED__": {"en0": {**target, "HTTPPort": port + 1}}}
            case "pac override":
                return {**target, "ProxyAutoConfigEnable": 1}
            case "unknown":
                return None
            case "error":
                raise RuntimeError("guest state unavailable")
            case _:
                return target

    configure_guest_proxy(FakeSsh(), host, port, read_active_proxy=active_proxy)
    assert writes == [configured] * restarts
    assert commands == ["killall configd"] * restarts
    assert len(observed) == reads
