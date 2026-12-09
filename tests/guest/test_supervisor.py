"""Host-side install/start/connect, against a fake SSH client (no VM)."""

from __future__ import annotations

from pathlib import Path

import pytest

from dokimos.guest.supervisor import ensure_token, install, start, stop


class FakeSsh:
    def __init__(self, respond=None, netstat=None):
        self.commands: list[str] = []
        self.files: dict[str, bytes] = {}
        self._respond = respond or (lambda cmd: (0, "", ""))
        self._netstat = list(netstat or [])

    def run(self, command: str, timeout: float | None = None) -> tuple[int, str, str]:
        self.commands.append(command)
        if "netstat" in command and self._netstat:
            return (0, self._netstat.pop(0), "")
        return self._respond(command)

    def put_file(self, local: Path, remote: str) -> None:
        self.files[remote] = Path(local).read_bytes()


def _build_dir(tmp_path: Path) -> Path:
    build = tmp_path / "build"
    build.mkdir()
    (build / "dokimos-guestd").write_bytes(b"daemon")
    (build / "dokimos-agent.dylib").write_bytes(b"agent")
    return build


def test_install_pushes_artifacts_and_token(tmp_path):
    ssh = FakeSsh()
    paths = install(ssh, _build_dir(tmp_path), "tok123")
    assert ssh.files[paths.daemon] == b"daemon"
    assert ssh.files[paths.agent] == b"agent"
    assert paths.plist in ssh.files
    assert any("tok123" in command for command in ssh.commands)  # token written
    assert any("chmod 755" in command for command in ssh.commands)


def test_install_requires_built_artifacts(tmp_path):
    empty = tmp_path / "build"
    empty.mkdir()
    with pytest.raises(FileNotFoundError):
        install(FakeSsh(), empty, "tok")


def test_start_launches_detached_for_the_session():
    # is_listening -> no; stop's wait -> no; start's wait -> LISTEN.
    ssh = FakeSsh(netstat=["", "", "*.29100 LISTEN"])
    assert start(ssh, port=29107) == "detached"
    assert any("DOKIMOS_PORT=29107" in command for command in ssh.commands)


def test_start_leaves_an_already_running_daemon():
    ssh = FakeSsh(netstat=["*.29100 LISTEN"])
    assert start(ssh) == "already"
    assert not any("nohup" in command for command in ssh.commands)


def test_ensure_token_reuses_an_existing_token():
    ssh = FakeSsh(respond=lambda cmd: (0, "aabbcc\n", ""))
    assert ensure_token(ssh) == "aabbcc"


def test_ensure_token_mints_and_writes_when_absent():
    ssh = FakeSsh()
    token = ensure_token(ssh)
    assert len(token) == 32
    assert any(token in command for command in ssh.commands)


def test_stop_boots_out_and_kills():
    ssh = FakeSsh()
    stop(ssh)
    assert any("bootout" in command for command in ssh.commands)
    assert any("killall" in command for command in ssh.commands)


def test_connect_classifies_an_unreachable_daemon(monkeypatch):
    import dokimos.guest.supervisor as supmod
    from dokimos.guest.faults import EnvironmentFault

    def boom(*args: object, **kwargs: object) -> None:
        raise ConnectionRefusedError(61, "refused")

    monkeypatch.setattr(supmod, "dial", boom)
    with pytest.raises(EnvironmentFault) as exc:
        supmod.connect("127.0.0.1", "tok", attempts=2)
    assert "127.0.0.1" in str(exc.value)
