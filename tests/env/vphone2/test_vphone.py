from __future__ import annotations

import json
from pathlib import Path

import pytest

from dokimos.env.vphone2.bundle import bundle_executable
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.vphone import DOWNLOAD_CONNECTIONS, TEMPLATE_LANGUAGES, VphoneCLI
from dokimos.host.runner import CommandResult
from tests.env.vphone2._fakes import FakeRunner, ok


def _cli(tmp: Path, results: list[CommandResult]) -> tuple[VphoneCLI, FakeRunner]:
    bundle = tmp / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    bundle_executable(bundle, "vphone-cli").write_text("x")
    runner = FakeRunner(results)
    return VphoneCLI(bundle, library_root=tmp / "machines", runner=runner), runner


def test_stage_argv_is_exact(tmp_path):
    # `template_adopt` parses `--json` output, so that one canned result must be JSON.
    results = [ok(""), ok(""), ok(""), ok(""), ok('{"id": "b3f8db4030e3"}'), ok("")]
    cli, runner = _cli(tmp_path, results)
    cli.vm_new("template-abcd1234", cpu=8, memory=8192, disk=64)
    cli.fw_prepare(
        "template-abcd1234", iphone_source="IOS", cloudos_source="CLOUD", device="iPhone17,3"
    )
    cli.fw_kernelcache("template-abcd1234")
    cli.cfw_install("template-abcd1234")
    cli.template_adopt("template-abcd1234", iphone_source="IOS", cloudos_source="CLOUD")
    cli.vm_create_from_template(
        "Durian", template="b3f8db4030e3", cpu=8, memory=8192, network="nat"
    )

    bin = str(bundle_executable(tmp_path / "VPhone.bundle", "vphone-cli"))
    lib = str(tmp_path / "machines")
    assert runner.calls[0] == [
        bin,
        "vm",
        "new",
        "template-abcd1234",
        "--cpu",
        "8",
        "--memory",
        "8192",
        "--disk-size",
        "64",
        "--library-root",
        lib,
    ]
    assert runner.calls[1][1:4] == ["fw", "prepare", "template-abcd1234"]
    assert "--iphone-source" in runner.calls[1] and "--cloudos-source" in runner.calls[1]
    # kernelcache is a *user* command (root does not build it) and stages+links in
    # one pass; there is no `sudo … --link-only`.
    assert runner.calls[2] == [
        bin,
        "fw",
        "kernelcache",
        "template-abcd1234",
        "--library-root",
        lib,
    ]
    assert runner.calls[3] == [
        "sudo",
        bin,
        "cfw",
        "install",
        "template-abcd1234",
        "--library-root",
        lib,
        "--keep-artifacts",
    ]
    assert (
        runner.calls[4][1:5] == ["vm", "template", "adopt", "template-abcd1234"]
        and "--json" in runner.calls[4]
    )
    assert (
        runner.calls[5][1:5] == ["vm", "create", "Durian", "--template"]
        and "--skip-first-boot" in runner.calls[5]
    )


def test_vm_list_parses_json(tmp_path):
    payload = json.dumps(
        [{"name": "Durian", "restoreInfo": {"ios": {"version": "27.2", "build": "24B119"}}}]
    )
    cli, _ = _cli(tmp_path, [ok(payload)])
    machines = cli.vm_list()
    assert [m.name for m in machines] == ["Durian"]
    assert not machines[0].running  # no socket under the (temp) library root


def test_template_find_returns_json(tmp_path):
    cli, _ = _cli(tmp_path, [ok('{"usable": true, "id": "b3f8db4030e3"}')])
    found = cli.template_find(
        iphone_source="IOS", cloudos_source="CLOUD", preset="standard", disk=64
    )
    assert found["id"] == "b3f8db4030e3"


def test_template_find_and_trim_agree_on_the_kept_languages(tmp_path):
    # The template key is `standard/1/<languages>`; if find and trim disagree,
    # find never matches a template we built and every create rebuilds it.
    cli, runner = _cli(tmp_path, [ok('{"usable": true, "id": "x"}'), ok("")])
    cli.template_find(iphone_source="IOS", cloudos_source="CLOUD", preset="standard", disk=64)
    cli.template_trim("template-abcd1234")
    find_argv, trim_argv = runner.calls[0], runner.calls[1]
    assert find_argv[find_argv.index("--keep-languages") + 1] == TEMPLATE_LANGUAGES
    assert trim_argv[trim_argv.index("--keep-languages") + 1] == TEMPLATE_LANGUAGES


def test_unreadable_json_is_a_diagnosis(tmp_path):
    cli, _ = _cli(tmp_path, [ok("not json")])
    with pytest.raises(Vphone2Error) as excinfo:
        cli.vm_list()
    assert "unreadable JSON" in str(excinfo.value)
    assert excinfo.value.plane == "environment"


def test_vm_launch_detached_starts_a_new_session(tmp_path, monkeypatch):
    from dokimos.env.vphone2 import vphone as mod

    seen = {}

    class _Popen:
        def __init__(self, argv, **kw):
            seen["argv"], seen["kw"] = argv, kw

    monkeypatch.setattr(mod.subprocess, "Popen", _Popen)
    cli, _ = _cli(tmp_path, [])
    cli.vm_launch_detached("Durian", log_path=tmp_path / "launch.log")
    assert seen["argv"][0:2] == [str(cli.binary), "vm"] and "launch" in seen["argv"]
    assert seen["kw"]["start_new_session"] is True


def test_guest_push_streams_via_the_socket_push_verb(tmp_path, monkeypatch):
    from dokimos.env.vphone2 import rpc as rpc_mod

    sent: list[dict] = []
    seen: dict = {}

    class _Rpc:
        def __init__(self, path, timeout=None):
            seen["path"], seen["timeout"] = path, timeout

        def send(self, payload):
            sent.append(payload)

    monkeypatch.setattr(rpc_mod, "VphonedRPC", _Rpc)
    cli, _ = _cli(tmp_path, [])
    src = tmp_path / "frida-server"
    src.write_bytes(b"\x7fELF\x00\x01\x02\x03 not ascii \xff\xfe")
    cli.guest_push("Durian", src, "/private/var/dokimos/frida-server", mode="755")

    # The socket `push` verb streams the file itself (any size); dokimos must not
    # ship the bytes as a capped base64 `files.write` RPC.
    assert sent == [
        {
            "t": "push",
            "local": str(src),
            "path": "/private/var/dokimos/frida-server",
            "mode": "755",
        }
    ]
    assert seen["path"] == tmp_path / "machines" / "Durian" / "vphone.sock"
    assert seen["timeout"] == 600.0  # a ~100 MB IPA needs more than the 30s RPC default


def test_guest_push_without_mode_omits_the_mode(tmp_path, monkeypatch):
    # install.py / frida.py's agent push call guest_push with no mode.
    from dokimos.env.vphone2 import rpc as rpc_mod

    sent: list[dict] = []

    class _Rpc:
        def __init__(self, path, timeout=None):
            pass

        def send(self, payload):
            sent.append(payload)

    monkeypatch.setattr(rpc_mod, "VphonedRPC", _Rpc)
    cli, _ = _cli(tmp_path, [])
    src = tmp_path / "app.ipa"
    src.write_bytes(b"ipa")
    cli.guest_push("Durian", src, "/private/var/tmp/app.ipa")
    assert sent == [{"t": "push", "local": str(src), "path": "/private/var/tmp/app.ipa"}]


def test_guest_push_failure_is_a_diagnosis_with_the_size(tmp_path, monkeypatch):
    from dokimos.env.vphone2 import rpc as rpc_mod
    from dokimos.env.vphone2.errors import TransportError

    class _Rpc:
        def __init__(self, path, timeout=None):
            self.socket_path = path

        def send(self, payload):
            raise TransportError("vphone.sock push failed", diagnosis="timed out")

    monkeypatch.setattr(rpc_mod, "VphonedRPC", _Rpc)
    cli, _ = _cli(tmp_path, [])
    src = tmp_path / "big.ipa"
    src.write_bytes(b"x" * (2 << 20))
    with pytest.raises(TransportError) as excinfo:
        cli.guest_push("Durian", src, "/private/var/tmp/big.ipa")
    diagnosis = excinfo.value.diagnosis
    assert "2.0 MB" in diagnosis and "600s" in diagnosis
    assert "socket only exists while" not in diagnosis  # not the misleading generic text


def test_guest_pull_streams_via_the_socket_pull_verb(tmp_path, monkeypatch):
    from dokimos.env.vphone2 import rpc as rpc_mod

    sent: list[dict] = []

    class _Rpc:
        def __init__(self, path, timeout=None):
            pass

        def send(self, payload):
            sent.append(payload)

    monkeypatch.setattr(rpc_mod, "VphonedRPC", _Rpc)
    cli, _ = _cli(tmp_path, [])
    host = tmp_path / "out.pcap"
    cli.guest_pull("Durian", "/private/var/tmp/cap.pcap", host)
    assert sent == [{"t": "pull", "path": "/private/var/tmp/cap.pcap", "local": str(host)}]


def test_wait_for_guest_polls_the_liveness_verb():
    from dokimos.env.vphone2.session import wait_for_guest
    from tests.env.vphone2._fakes import FakeRpc

    rpc = FakeRpc({"ping": [RuntimeError("not up"), None]})
    assert wait_for_guest(rpc, timeout=5, sleep=lambda _s: None) is True


def test_checked_raises_on_non_zero_exit(tmp_path):
    import pytest

    from dokimos.env.vphone2.errors import Vphone2Error

    cli, _ = _cli(tmp_path, [ok("", stderr="AMFI blocked vphone-vm", returncode=137)])
    with pytest.raises(Vphone2Error) as exc:
        cli.fw_patch("Durian")
    assert "AMFI blocked vphone-vm" in str(exc.value)


def test_restore_raises_on_non_zero(tmp_path):
    import pytest

    from dokimos.env.vphone2.errors import Vphone2Error

    cli, _ = _cli(tmp_path, [ok("", stderr="restore failed", returncode=1)])
    with pytest.raises(Vphone2Error):
        cli.restore("Durian")


def test_sink_routes_stage_commands_through_the_stream(tmp_path, monkeypatch):
    cli, _ = _cli(tmp_path, [ok("captured")])
    streamed: list[list[str]] = []

    def fake_stream(argv, timeout):
        streamed.append(argv)
        return ok("streamed")

    monkeypatch.setattr(cli, "_stream", fake_stream)
    cli.set_line_sink(lambda _line: None)
    assert cli.fw_patch("Durian").stdout == "streamed"
    assert streamed[0][1:4] == ["fw", "patch", "Durian"]
    cli.set_line_sink(None)
    assert cli.fw_patch("Durian").stdout == "captured"  # no sink -> captured


def test_fw_prepare_passes_download_connections(tmp_path):
    cli, runner = _cli(tmp_path, [ok("")])
    cli.fw_prepare("template-x", iphone_source="IOS", cloudos_source="CLOUD")
    argv = runner.calls[0]
    assert argv[argv.index("--download-connections") + 1] == str(DOWNLOAD_CONNECTIONS)


def test_fw_prepare_uses_the_constructor_connection_count(tmp_path):
    bundle = tmp_path / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    bundle_executable(bundle, "vphone-cli").write_text("x")
    runner = FakeRunner([ok("")])
    cli = VphoneCLI(bundle, library_root=tmp_path / "m", runner=runner, download_connections=4)
    cli.fw_prepare("t", iphone_source="IOS", cloudos_source="CLOUD")
    argv = runner.calls[0]
    assert argv[argv.index("--download-connections") + 1] == "4"


def test_stream_feeds_each_line_and_captures(tmp_path):
    cli, _ = _cli(tmp_path, [])
    seen: list[str] = []
    cli.set_line_sink(seen.append)
    res = cli._execute(["/bin/sh", "-c", "printf 'a\\nb\\n'"], 5.0)
    assert res.returncode == 0
    assert seen[0].startswith("$ ")  # the command echo
    assert "a" in seen and "b" in seen  # fed live
    assert "a" in res.stdout and "b" in res.stdout  # and captured
