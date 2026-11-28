from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.attach import (
    AttachAborted,
    AttachDeps,
    attach,
)


class Deps(AttachDeps):
    def __init__(
        self,
        *,
        vms=("assess-app-1",),
        ip="192.168.64.9",
        sock_ok=True,
        flows=7,
        container="/cnt/AAA",
    ):
        self.vm_list = lambda: list(vms)
        self.locator = lambda name: ip
        self.sock_ok = sock_ok

        def socket_check(name: str) -> None:
            if not self.sock_ok:
                raise RuntimeError("no active VM view")

        self.socket_check = socket_check
        fake_ctl = type("C", (), {"flows": lambda s, host=None, limit=200: [0] * flows})
        self.controller = lambda: fake_ctl()
        self.ssh_connect = lambda addr: object()
        self.locate_container = lambda ssh, bid: container


def _manifest_run_dir(tmp_path: Path, vm_name: str | None, bundle_id: str | None) -> Path:
    import json

    run_dir = tmp_path / "runs" / "assess-app-1"
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({"vm_name": vm_name, "bundle_id": bundle_id}))
    return run_dir


def test_run_dir_target_resolves_vm_and_card_fields(tmp_path, capsys):
    run_dir = _manifest_run_dir(tmp_path, "assess-app-1", "com.dokimos.fixture")
    code = attach(str(run_dir), DokimosConfig(), shell=False, deps=Deps())
    assert code == 0
    out = capsys.readouterr().out
    assert "ssh root@192.168.64.9 -p 22222" in out
    assert "ssh -L 27042:127.0.0.1:27042 root@192.168.64.9 -p 22222" in out
    assert "flows: 7" in out and "com.dokimos.fixture" in out and "/cnt/AAA" in out


def test_direct_vm_name_target(tmp_path, capsys):
    code = attach("assess-app-1", DokimosConfig(), shell=False, deps=Deps())
    assert code == 0
    assert "assess-app-1" in capsys.readouterr().out


def test_static_only_run_dir_aborts(tmp_path):
    run_dir = _manifest_run_dir(tmp_path, None, None)
    with pytest.raises(AttachAborted) as exc:
        attach(str(run_dir), DokimosConfig(), shell=False, deps=Deps())
    assert "static-only" in exc.value.diagnosis or "no VM" in exc.value.diagnosis


def test_unknown_vm_name_aborts_with_diagnosis(tmp_path):
    with pytest.raises(AttachAborted) as exc:
        attach("assess-nope", DokimosConfig(), shell=False, deps=Deps())
    assert "assess-app-1" in exc.value.diagnosis  # names the VMs that DO exist


def test_stopped_vm_socket_failure_aborts_never_fabricates(tmp_path):
    with pytest.raises(AttachAborted) as exc:
        attach("assess-app-1", DokimosConfig(), shell=False, deps=Deps(sock_ok=False))
    assert "vphone.sock" in str(exc.value) or "vphone.sock" in exc.value.diagnosis


def test_control_api_unreachable_degrades_to_none_flows(tmp_path, capsys):
    deps = Deps()

    def _raise():
        raise OSError("control api down")

    deps.controller = _raise
    code = attach("assess-app-1", DokimosConfig(), shell=False, deps=deps)
    assert code == 0
    assert "flows: unreachable" in capsys.readouterr().out


def test_shell_true_execs_ssh(tmp_path, capsys):
    execed = []
    deps = Deps()
    deps.exec_ssh = lambda addr: execed.append(addr)
    code = attach("assess-app-1", DokimosConfig(), shell=True, deps=deps)
    assert code == 0 and execed == ["192.168.64.9"]


def test_no_shell_never_execs(tmp_path):
    execed = []
    deps = Deps()
    deps.exec_ssh = lambda addr: execed.append(addr)
    attach("assess-app-1", DokimosConfig(), shell=False, deps=deps)
    assert execed == []


def test_vm_list_env_failure_aborts_with_diagnosis(tmp_path):
    """A broken vphone floor must surface as AttachAborted with the underlying
    diagnosis — never a raw VphoneError traceback."""
    from dokimos.env.vphone_cli import VphoneError

    def broken_vm_list():
        raise VphoneError("vphone CLI failed", diagnosis="reinstall / check PATH")

    deps = Deps()
    deps.vm_list = broken_vm_list
    with pytest.raises(AttachAborted) as exc:
        attach("assess-app-1", DokimosConfig(), shell=False, deps=deps)
    assert "could not list dokimos VMs" in str(exc.value)
    assert "vphone CLI failed" in exc.value.diagnosis  # _diagnosis_of keeps the cause
    assert "reinstall / check PATH" in exc.value.diagnosis
