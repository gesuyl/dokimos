import io
import tarfile

import paramiko
import pytest

from dokimos.env import ssh as ssh_mod
from dokimos.env.ssh import SshClient, SshError, connect, wait_ssh_ready


class FakeSSHClient:
    def __init__(self):
        self.commands: list[str] = []
        self.files: dict[str, bytes] = {}
        self.connected = False
        self.fail_next = 0

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, hostname, port, username, password, timeout, **kwargs):
        if self.fail_next > 0:
            self.fail_next -= 1
            raise OSError("connection refused")
        self.connected = True

    def exec_command(self, cmd, timeout=None):
        outer = self
        outer.commands.append(cmd)
        payload = io.BytesIO()

        class Chan:
            def recv_exit_status(self):
                return FakeSSHClient._interpret(client=outer, cmd=cmd, payload=payload.getvalue())

            def shutdown_write(self):
                pass

        class Stdin:
            def __init__(self):
                self.channel = Chan()

            def write(self, data):
                payload.write(data)

        class Out:
            def __init__(self, chan):
                self.channel = chan

            def read(self):
                return FakeSSHClient._read(client=outer, cmd=cmd)

            def readerr(self):
                return b""

        chan = Chan()
        return Stdin(), Out(chan), Out(chan)

    @staticmethod
    def _interpret(client, cmd, payload):
        body = cmd.split("; ", 1)[-1] if cmd.startswith("export") else cmd
        if body.startswith("cat > "):
            client.files[body[6:].strip()] = payload
        elif "tar -C" in body and "-xf -" in body:
            remote_dir = body.split("tar -C ")[1].split(" ")[0]
            with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
                for member in tar.getmembers():
                    if member.isfile():
                        client.files[f"{remote_dir}/{member.name}"] = tar.extractfile(member).read()
        return 0

    @staticmethod
    def _read(client, cmd):
        body = cmd.split("; ", 1)[-1] if cmd.startswith("export") else cmd
        if body.startswith("cat ") and ">" not in body:
            return client.files.get(body[4:].strip(), b"")
        return b"uid=0(root)"  # default stdout for run()-style commands

    def open_sftp(self):
        raise AssertionError("transfers must stream over exec, never SFTP")

    def close(self):
        self.connected = False


def test_connect_retries_then_succeeds():
    fake = FakeSSHClient()
    fake.fail_next = 2
    client = connect("192.168.64.23", ssh_mod.SshConfig(), client_factory=lambda: fake)
    assert client.run("id")[0] == 0
    assert "uid=0(root)" in client.run("id")[1]


def test_connect_wraps_paramiko_auth_failure():
    class AuthFailingClient(FakeSSHClient):
        def connect(self, hostname, port, username, password, timeout, **kwargs):
            raise paramiko.AuthenticationException("Authentication failed.")

    with pytest.raises(SshError) as exc:
        connect("192.168.64.23", ssh_mod.SshConfig(), client_factory=AuthFailingClient)
    assert "Authentication" in exc.value.diagnosis or "Authentication" in str(exc.value)


def test_wait_ssh_ready_wraps_paramiko_auth_failure(monkeypatch):
    def _auth_fail(ip, cfg, client_factory=None):
        raise paramiko.AuthenticationException("Authentication failed.")

    monkeypatch.setattr(ssh_mod, "connect", _auth_fail)
    with pytest.raises(SshError) as exc:
        wait_ssh_ready("192.168.64.23", ssh_mod.SshConfig(), timeout=0.3)
    assert "Authentication" in exc.value.diagnosis or "Authentication" in str(exc.value)


def test_wait_ssh_ready_raises_with_diagnosis(monkeypatch):
    def _refuse(ip, cfg, client_factory=None):
        raise OSError("refused")

    monkeypatch.setattr(ssh_mod, "connect", _refuse)
    with pytest.raises(SshError) as exc:
        wait_ssh_ready("192.168.64.23", ssh_mod.SshConfig(), timeout=0.3)
    assert "refused" in exc.value.diagnosis


def test_transfers_never_touch_sftp(tmp_path):
    fake = FakeSSHClient()
    client = SshClient(fake)
    src = tmp_path / "note.txt"
    src.write_bytes(b"x")
    client.put_file(src, "/tmp/note.txt")  # would raise via the fake if SFTP were used
    assert fake.files["/tmp/note.txt"] == b"x"


def test_put_directory_streams_tar(tmp_path):
    fake = FakeSSHClient()
    client = SshClient(fake)

    app = tmp_path / "Demo.app"
    (app / "Frameworks").mkdir(parents=True)
    (app / "Info.plist").write_bytes(b"bplist00-real")
    (app / "DemoApp").write_bytes(b"MH\x00")
    (app / "Frameworks" / "lib.dylib").write_bytes(b"dylib")

    remote = "/var/containers/Bundle/Application/abc12345/Demo.app"
    client.put_directory(app, remote)

    assert fake.files == {
        f"{remote}/Info.plist": b"bplist00-real",
        f"{remote}/DemoApp": b"MH\x00",
        f"{remote}/Frameworks/lib.dylib": b"dylib",
    }
    assert any("mkdir -p" in c and remote in c for c in fake.commands)


def test_put_file_and_get_file_round_trip(tmp_path):
    fake = FakeSSHClient()
    client = SshClient(fake)

    src = tmp_path / "evidence.txt"
    src.write_bytes(b"observed-payload")
    client.put_file(src, "/var/mobile/evidence.txt")
    assert fake.files["/var/mobile/evidence.txt"] == b"observed-payload"

    fetched = tmp_path / "fetched.txt"
    client.get_file("/var/mobile/evidence.txt", fetched)
    assert fetched.read_bytes() == b"observed-payload"


def test_run_prefixes_rootless_guest_path():
    fake = FakeSSHClient()
    client = connect("192.168.64.2", ssh_mod.SshConfig(), client_factory=lambda: fake)
    client.run("id")
    assert fake.commands[0].startswith("export PATH=/var/jb/usr/bin:/var/jb/usr/sbin")
    assert fake.commands[0].endswith("id")


def test_reconnecting_ssh_survives_transport_death():
    import paramiko as pk

    calls = {"n": 0}

    class EarlyDeath(FakeSSHClient):
        def exec_command(self, cmd, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise pk.SSHException("Socket is closed")
            return super().exec_command(cmd, timeout)

    from dokimos.env.ssh import ReconnectingSsh

    first, second = SshClient(EarlyDeath()), SshClient(FakeSSHClient())
    wrapper = ReconnectingSsh(first, reconnect=lambda: second)
    rc, out, _ = wrapper.run("id")
    assert rc == 0 and "uid=0" in out
    assert wrapper._client is second


def test_get_file_is_binary_safe(tmp_path):
    fake = FakeSSHClient()
    client = SshClient(fake)
    fake.files["/var/preferences/SystemConfiguration/preferences.plist"] = (
        b"bplist00\xd2\x00\x01\x02\xff"  # binary plist header + raw bytes
    )
    dest = tmp_path / "prefs.plist"
    client.get_file("/var/preferences/SystemConfiguration/preferences.plist", dest)
    assert dest.read_bytes() == b"bplist00\xd2\x00\x01\x02\xff"


class EHOSTClient(FakeSSHClient):
    def connect(self, *args, **kwargs):
        raise OSError(65, "No route to host")


def test_connect_ehostunreach_names_local_network_privacy():
    from dokimos.config import DokimosConfig, SshConfig
    from dokimos.env.transport import GuestTransport

    # transport=direct: never relay, so the LNP refusal surfaces as a diagnosis.
    direct = GuestTransport(DokimosConfig(transport="direct"))
    with pytest.raises(SshError) as exc:
        connect("192.168.64.9", SshConfig(), client_factory=EHOSTClient, transport=direct)
    assert "Local Network Privacy" in exc.value.diagnosis
    assert "192.168.64.0/24" in exc.value.diagnosis


class RelayClient(FakeSSHClient):
    def connect(self, hostname, port, username, password, timeout, **kwargs):
        if hostname != "127.0.0.1":
            raise OSError(65, "No route to host")
        self.connected = True


class TimeoutClient(FakeSSHClient):
    def connect(self, *args, **kwargs):
        raise OSError("Operation timed out")


class _FakeTransport:
    def __init__(self):
        self.mode = "direct"
        self.relayed = False
        self.enabled: list[str] = []

    def endpoint(self, ip, cfg):
        from dokimos.env.transport import DialTarget

        if self.mode == "relay":
            return DialTarget("127.0.0.1", 59999)
        return DialTarget(ip, cfg.port)

    def can_relay(self):
        return self.mode != "relay"

    def enable_relay(self, ip, cfg):
        self.mode = "relay"
        self.relayed = True
        self.enabled.append(ip)
        return True


def test_connect_relays_on_lnp_denial():
    from dokimos.config import SshConfig

    t = _FakeTransport()
    client = connect("192.168.64.9", SshConfig(), client_factory=RelayClient, transport=t)
    assert isinstance(client, SshClient)
    assert t.relayed is True and t.enabled == ["192.168.64.9"]


def test_connect_timeout_is_not_masked_by_relay():
    from dokimos.config import SshConfig

    t = _FakeTransport()
    with pytest.raises(SshError):
        connect("192.168.64.9", SshConfig(), client_factory=TimeoutClient, transport=t)
    assert t.relayed is False
