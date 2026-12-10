from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.env import lifecycle
from dokimos.env.golden import GoldenReport
from dokimos.env.lifecycle import (
    ProvisioningError,
    clean_assessments,
    clone_for_assessment,
    ensure_golden,
)
from dokimos.env.vphone_cli import VmReport, VphoneError


class FakeVphone:
    def __init__(self, existing=("dokimos-golden",)):
        self.existing = set(existing)
        self.calls: list[tuple[str, ...]] = []

    def vm_list(self):
        return [VmReport(name=name) for name in sorted(self.existing)]

    def vm_exists(self, name):
        return name in self.existing

    def version(self):
        return "1.0.0"

    def vm_create(self, name, *, variant, frida):
        self.calls.append(("create", name, variant, frida))
        self.existing.add(name)

    def vm_import(self, archive, name):
        self.calls.append(("import", Path(archive), name))
        self.existing.add(name)

    def vm_launch(self, name, *, headless, log_path):
        self.calls.append(("launch", name, headless))

    def vm_stop(self, name):
        self.calls.append(("stop", name))

    def vm_delete(self, name):
        self.calls.append(("delete", name))
        self.existing.discard(name)

    def vm_export(self, name, out):
        self.calls.append(("export", name))
        out.write_bytes(b"new archive")

    def vm_info(self, name):
        return VmReport(name=name, ios_version="26.1", variant="jb")


class FakeSsh:
    def __init__(self):
        self.closed = False

    def run(self, cmd, timeout=None):
        return 0, "/usr/bin/x\n", ""

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _locator_double():
    """A GuestLocator stand-in: constructed with (vphone, vm_root), resolves any VM."""
    return type(
        "L",
        (),
        {"resolve": lambda self, vm_name, log_path, timeout=300.0: "192.168.64.9"},
    )()


def test_ensure_golden_skips_create_when_present(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    vphone = FakeVphone()
    cfg = DokimosConfig(vphone_root=tmp_path)
    report = ensure_golden(vphone, cfg)
    assert not any(c[0] == "create" for c in vphone.calls)
    assert ("stop", cfg.golden_name) in vphone.calls
    assert ("export", cfg.golden_name) not in vphone.calls
    assert not (tmp_path / "exports").exists()
    assert report.ios_version == "26.1"


def test_ensure_golden_prints_stage_lines(tmp_path, monkeypatch, capsys):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    vphone = FakeVphone()
    cfg = DokimosConfig(vphone_root=tmp_path)
    report = ensure_golden(vphone, cfg, export=True)
    out = capsys.readouterr().out
    for stage in (
        "golden: VM",
        "golden: launching headless",
        "golden: waiting for guest IP (up to 300s)",
        "golden: verifying guest tools",
        "golden: stopping",
        "golden: exporting → ",
    ):
        assert stage in out, stage
    assert report.ios_version == "26.1"


@pytest.mark.parametrize("fails", [False, True])
def test_ensure_golden_replaces_backup_only_after_export(tmp_path, monkeypatch, fails):
    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    vphone = FakeVphone()
    cfg = DokimosConfig(vphone_root=tmp_path)
    archive = tmp_path / "exports" / f"{cfg.golden_name}.tzst"
    archive.parent.mkdir()
    archive.write_bytes(b"previous archive")

    def export(name, out):
        assert ("stop", name) in vphone.calls
        assert out != archive
        assert out.name == archive.name
        out.write_bytes(b"new archive")
        assert archive.read_bytes() == b"previous archive"
        if fails:
            raise VphoneError("export failed", diagnosis="fixture failure")

    monkeypatch.setattr(vphone, "vm_export", export)

    def ensure():
        return ensure_golden(
            vphone,
            cfg,
            export=True,
            ssh_wait=lambda ip, ssh_config: FakeSsh(),
            locator_factory=lambda vphone, vm_root: _locator_double(),
        )

    if fails:
        with pytest.raises(VphoneError, match="export failed"):
            ensure()
    else:
        ensure()
    assert archive.read_bytes() == (b"previous archive" if fails else b"new archive")
    assert list(archive.parent.iterdir()) == [archive]


def test_ensure_golden_creates_when_missing(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    vphone = FakeVphone(existing=())
    ensure_golden(vphone, DokimosConfig(vphone_root=tmp_path))
    assert any(c[0] == "create" and c[2] == "jb" and c[3] is True for c in vphone.calls)


def test_ensure_golden_missing_tools_raises_rebuild_diagnosis(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    connections: list[FakeSsh] = []

    def fake_wait(ip, cfg, timeout=180):
        ssh = FakeSsh()
        connections.append(ssh)
        return ssh

    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "verify_guest_tools", lambda ssh: {"uiopen": False})
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", fake_wait)
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    with pytest.raises(ProvisioningError) as exc:
        ensure_golden(FakeVphone(), DokimosConfig(vphone_root=tmp_path))
    assert "rebuild" in exc.value.diagnosis
    # The SSH connection must close even on the provisioning-failure path.
    assert connections[0].closed is True


class FakeCopyRunner:
    """Records cp -cR argv; the golden dir 'exists' when staged in tmp_path."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def run(self, args, timeout=None):
        from dokimos.host.runner import CommandResult

        self.calls.append(list(args))
        return CommandResult(list(args), 0, "", "")


def test_clone_for_assessment_apfs_clones_golden(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    golden = tmp_path / "VMs" / "dokimos-golden"
    golden.mkdir(parents=True)
    cfg = DokimosConfig(vphone_root=tmp_path)
    runner = FakeCopyRunner()
    vphone = FakeVphone()
    name, ip = clone_for_assessment(vphone, cfg, "demoapp", run_logs=tmp_path, copy_runner=runner)
    assert name.startswith("assess-demoapp-")
    assert ip == "192.168.64.9"
    assert runner.calls == [["cp", "-cR", str(golden), str(tmp_path / "VMs" / name)]]
    assert any(
        c[0] == "launch" and c[2] is False for c in vphone.calls
    )  # windowed (vphone.sock needed)


def test_clone_for_assessment_requires_stopped_golden(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    golden = tmp_path / "VMs" / "dokimos-golden"
    golden.mkdir(parents=True)
    (golden / "vphone.sock").write_bytes(b"")

    def live(path):  # socket answers => VM is running
        return {"ok": True}

    monkeypatch.setattr(
        "dokimos.env.socket.VphoneSocket",
        lambda p: type("LiveSock", (), {"call": staticmethod(live)})(),
    )
    with pytest.raises(ProvisioningError) as exc:
        clone_for_assessment(
            FakeVphone(),
            DokimosConfig(vphone_root=tmp_path),
            "demoapp",
            run_logs=tmp_path,
            copy_runner=FakeCopyRunner(),
        )
    assert "running" in exc.value.diagnosis.lower()


def test_clone_for_assessment_requires_golden_vm(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    with pytest.raises(ProvisioningError) as exc:
        clone_for_assessment(
            FakeVphone(),
            DokimosConfig(vphone_root=tmp_path),
            "demoapp",
            run_logs=tmp_path,
            copy_runner=FakeCopyRunner(),
        )
    assert "env ensure" in exc.value.diagnosis


class _LsofRunner:
    """CommandRunner double: reports every VM dir whose name is in `held` as
    holding its Disk.img (lsof pids out); rc 0 + empty stdout otherwise. Also
    answers `cp` with success so the copy path stays fake-driven."""

    def __init__(self, held: set[str]) -> None:
        self.held = held

    def run(self, args: list[str], timeout: float | None = None):
        from dokimos.host.runner import CommandResult

        if args[:1] == ["/usr/sbin/lsof"]:
            name = Path(args[-1]).parent.name
            out = "4242\n" if name in self.held else ""
            return CommandResult(list(args), 0, out, "")
        return CommandResult(list(args), 0, "", "")


def _layout_vms(root: Path, *names: str) -> None:
    for name in names:
        vm_dir = root / "VMs" / name
        vm_dir.mkdir(parents=True, exist_ok=True)
        (vm_dir / "Disk.img").write_bytes(b"")


def test_clone_refuses_while_foreign_vm_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    _layout_vms(tmp_path, "dokimos-golden", "assess-stale-1")

    with pytest.raises(ProvisioningError) as exc_info:
        lifecycle.clone_for_assessment(
            FakeVphone(),
            DokimosConfig(vphone_root=tmp_path),
            "app",
            run_logs=tmp_path / "logs",
            copy_runner=_LsofRunner(held={"assess-stale-1"}),
        )
    assert exc_info.value.running_vms == ["assess-stale-1"]
    assert "assess-stale-1" in str(exc_info.value)
    assert "env clean" in exc_info.value.diagnosis


def test_clone_allows_idle_foreign_vms_and_held_golden(tmp_path, monkeypatch):
    # Held Disk.img on the GOLDEN does not trip the foreign guard (the
    # golden has its own running check); idle foreign bundles don't either.
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    _layout_vms(tmp_path, "dokimos-golden", "assess-idle")

    name, ip = lifecycle.clone_for_assessment(
        FakeVphone(),
        DokimosConfig(vphone_root=tmp_path),
        "app",
        run_logs=tmp_path / "logs",
        copy_runner=_LsofRunner(held={"dokimos-golden"}),
    )
    assert name.startswith("assess-app-")


def test_provisioning_error_running_vms_defaults_none():
    err = ProvisioningError("boom", diagnosis="fix it")
    assert err.running_vms is None


def test_clean_removes_only_assess_vms():
    vphone = FakeVphone(existing=("dokimos-golden", "assess-a-1", "assess-b-2"))
    removed = clean_assessments(vphone)
    assert sorted(removed) == ["assess-a-1", "assess-b-2"]
    assert vphone.existing == {"dokimos-golden"}


def test_clean_includes_golden_only_with_flag():
    vphone = FakeVphone(existing=("dokimos-golden", "assess-a-1"))
    assert clean_assessments(vphone) == ["assess-a-1"]
    vphone = FakeVphone(existing=("dokimos-golden", "assess-a-1"))
    removed = clean_assessments(vphone, include_golden=True)
    assert sorted(removed) == ["assess-a-1", "dokimos-golden"]
    assert vphone.existing == set()


def test_stale_socket_does_not_block_clone(tmp_path, monkeypatch):
    from dokimos.env import lifecycle
    from dokimos.env.socket import SocketError

    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    golden = tmp_path / "VMs" / "dokimos-golden"
    golden.mkdir(parents=True)
    (golden / "vphone.sock").write_bytes(b"")  # stale socket file

    def stale(path):  # the probe raises => treated as not running
        raise SocketError("vphone.sock call screenshot failed", diagnosis="refused")

    monkeypatch.setattr(
        "dokimos.env.socket.VphoneSocket",
        lambda p: type("DeadSock", (), {"call": staticmethod(stale)})(),
    )
    name, ip = clone_for_assessment(
        FakeVphone(),
        DokimosConfig(vphone_root=tmp_path),
        "demoapp",
        run_logs=tmp_path,
        copy_runner=FakeCopyRunner(),
    )
    assert name.startswith("assess-demoapp-")


def test_ensure_golden_waits_for_jb_setup_completion(tmp_path, monkeypatch):
    from dokimos.env import lifecycle

    checks = {"verify": 0, "marker": 0}
    tools_ok = {"now": False}

    def fake_verify(ssh):
        checks["verify"] += 1
        return {"uiopen": tools_ok["now"]}

    class MarkerSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            if "vphone_jb_setup.sh complete" in cmd:
                checks["marker"] += 1
                if checks["marker"] >= 2:
                    tools_ok["now"] = True
                    return 0, "", ""
                return 1, "", ""
            return 0, "/usr/bin/x\n", ""

    monkeypatch.setattr(lifecycle, "stage_extra_debs", lambda *a, **k: [])
    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "verify_guest_tools", fake_verify)
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: MarkerSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    monkeypatch.setattr(lifecycle, "_JB_SETUP_WAIT", 1.0)
    monkeypatch.setattr(lifecycle, "_JB_SETUP_POLL", 0.05)
    report = ensure_golden(
        FakeVphone(existing=("dokimos-golden",)), DokimosConfig(vphone_root=tmp_path)
    )
    assert report is not None
    assert checks["verify"] >= 2


def test_launch_and_verify_golden_reports_the_contract(tmp_path, monkeypatch):
    from dokimos.env import lifecycle
    from dokimos.env.lifecycle import launch_and_verify_golden

    monkeypatch.setattr(
        lifecycle, "verify_golden", lambda ssh, **k: GoldenReport(True, "0.1.0", 1, True)
    )
    monkeypatch.setattr(lifecycle, "wait_ssh_ready", lambda ip, cfg, timeout=180: FakeSsh())
    monkeypatch.setattr(lifecycle, "GuestLocator", lambda vphone, vm_root: _locator_double())
    vphone = FakeVphone()
    cfg = DokimosConfig(vphone_root=tmp_path)
    report = launch_and_verify_golden(vphone, cfg)
    assert report.ok
    assert ("launch", cfg.golden_name, True) in vphone.calls
    assert ("stop", cfg.golden_name) in vphone.calls


def test_launch_and_verify_golden_requires_the_golden(tmp_path):
    from dokimos.env.lifecycle import launch_and_verify_golden

    vphone = FakeVphone(existing=())
    with pytest.raises(ProvisioningError):
        launch_and_verify_golden(vphone, DokimosConfig(vphone_root=tmp_path))
