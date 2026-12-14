from __future__ import annotations

import pytest

from dokimos.env.vphone2.create import CreateRunner
from tests.env.vphone2._fakes import ok


class _FakeProc:
    """A detached launch: `poll() is None` while it runs, a code once it exits."""

    def __init__(self, *, alive: bool = True, returncode: int = 0):
        self._rc = None if alive else returncode

    def poll(self):
        return self._rc

    def wait(self, timeout=None):
        return self._rc


class _FakeVphone:
    def __init__(self, *, template=None):
        self.calls: list[str] = []
        self._template = template  # None => build, id => clone

    def template_find(self, **kw):
        self.calls.append("find")
        return {"usable": self._template is not None, "id": self._template, "reason": "none"}

    def vm_new(self, name, **kw):
        self.calls.append("new")

    def fw_prepare(self, name, **kw):
        self.calls.append("prepare")

    def fw_kernelcache(self, name):
        self.calls.append("kernelcache")
        return type("R", (), {"stdout": "[=] needs no mix", "returncode": 0})()

    def fw_patch(self, name, **kwargs):
        self.calls.append("patch")

    def vm_launch_dfu(self, name, *, log_path):
        self.calls.append("dfu")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        (log_path.parent / "udid-prediction.txt").write_text("ECID=0xFE01\n")
        return _FakeProc()

    def recovery_probe(self, ecid):
        self.calls.append("probe")
        return ok("")

    def restore(self, name):
        self.calls.append("restore")

    def vm_stop(self, name):
        self.calls.append("stop")

    def cfw_install(self, name):
        self.calls.append("cfw")

    def template_trim(self, name, **kw):
        self.calls.append("trim")

    def template_setup(self, name):
        self.calls.append("setup")

    def template_adopt(self, name, **kw):
        self.calls.append("adopt")
        return {"id": "b3f8db4030e3"}

    def vm_create_from_template(self, name, **kw):
        self.calls.append("clone")

    def vm_launch_detached(self, name, *, log_path):
        self.calls.append("firstboot")
        return _FakeProc()


def _runner(cli, tmp_path, arms):
    return CreateRunner(
        cli,
        bundle=tmp_path / "VPhone.bundle",
        library_root=tmp_path / "machines",
        arm=lambda *a, **k: arms.append("arm") or "clean",
        sleep=lambda _s: None,
    )


def test_cold_build_runs_the_whole_sequence(tmp_path):
    cli = _FakeVphone()
    arms: list[str] = []
    result = _runner(cli, tmp_path, arms).run("Durian", iphone_source="IOS", cloudos_source="CLOUD")
    assert result.ok and result.template_id == "b3f8db4030e3"
    assert cli.calls == [
        "find",
        "new",
        "prepare",
        "kernelcache",
        "patch",
        "dfu",
        "probe",
        "restore",
        "stop",
        "cfw",
        "trim",
        "setup",
        "adopt",
        "clone",
        "firstboot",
    ]
    assert arms == ["arm", "arm"]  # re-armed before the DFU boot and the first boot


def test_warm_template_skips_the_build(tmp_path):
    cli = _FakeVphone(template="b3f8db4030e3")
    result = _runner(cli, tmp_path, []).run("Durian", iphone_source="IOS", cloudos_source="CLOUD")
    assert result.ok
    assert cli.calls == ["find", "clone", "firstboot"]


def test_failure_names_the_adopt_stage(tmp_path):
    class _AdoptBoom(_FakeVphone):
        def template_adopt(self, name, **kw):
            raise RuntimeError("adopt boom")

    result = _runner(_AdoptBoom(), tmp_path, []).run(
        "Durian", iphone_source="IOS", cloudos_source="CLOUD"
    )
    assert not result.ok and result.failed_stage == "adopt template"


def test_a_failed_restore_still_stops_the_detached_boot(tmp_path):
    # The DFU boot is session-detached, so a failure between the launch and the
    # explicit stop must still stop it, or it lingers on the (later deleted)
    # machine.
    class _RestoreBoom(_FakeVphone):
        def restore(self, name):
            self.calls.append("restore")
            raise RuntimeError("restore failed")

    cli = _RestoreBoom()
    result = _runner(cli, tmp_path, []).run("Durian", iphone_source="IOS", cloudos_source="CLOUD")
    assert not result.ok and result.failed_stage == "restore"
    assert cli.calls[-1] == "stop"  # the detached DFU boot was stopped


def test_dfu_boot_that_dies_early_is_a_diagnosis(tmp_path):
    class _DfuDies(_FakeVphone):
        def vm_launch_dfu(self, name, *, log_path):
            self.calls.append("dfu")
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text("VZErrorDomain: virtualization unavailable")
            return _FakeProc(alive=False, returncode=1)

    result = _runner(_DfuDies(), tmp_path, []).run(
        "Durian", iphone_source="IOS", cloudos_source="CLOUD"
    )
    assert not result.ok and result.failed_stage == "restore"
    assert "virtualization unavailable" in result.detail


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("ECID=0x9\n", "0x9"),
        ("UDID=00FE01-6EFCCD5B\n", "6EFCCD5B"),
        ("garbage\n", ""),
    ],
)
def test_ecid_parsing(tmp_path, text, want):
    cli = _FakeVphone()
    runner = _runner(cli, tmp_path, [])
    machine = tmp_path / "machines" / "template-x"
    machine.mkdir(parents=True)
    (machine / "udid-prediction.txt").write_text(text)
    assert runner._ecid("template-x") == want


def test_boot_retries_once_after_rearming(tmp_path):
    log = tmp_path / "dfu.log"
    seq = iter([("error: AMFI blocked vphone-vm", False), ("ok", True)])

    def start():
        text, alive = next(seq)
        log.write_text(text)
        return _FakeProc(alive=alive, returncode=0 if alive else 137)

    arms: list[str] = []
    runner = _runner(_FakeVphone(), tmp_path, arms)
    proc = runner._boot_detached(start, log_path=log)
    assert proc.poll() is None
    assert arms == ["arm", "arm"]  # arm before each attempt


def test_boot_reports_a_double_block(tmp_path):
    log = tmp_path / "dfu.log"

    def start():
        log.write_text("error: AMFI blocked vphone-vm")
        return _FakeProc(alive=False, returncode=137)

    runner = _runner(_FakeVphone(), tmp_path, [])
    with pytest.raises(RuntimeError, match="twice"):
        runner._boot_detached(start, log_path=log)


def test_boot_reraises_a_non_blocked_failure(tmp_path):
    log = tmp_path / "dfu.log"

    def start():
        log.write_text("disk full")
        return _FakeProc(alive=False, returncode=1)

    arms: list[str] = []
    runner = _runner(_FakeVphone(), tmp_path, arms)
    with pytest.raises(RuntimeError, match="disk full"):
        runner._boot_detached(start, log_path=log)
    assert arms == ["arm"]  # no retry for a non-block failure


def test_boot_reraises_a_non_blocked_second_failure(tmp_path):
    log = tmp_path / "dfu.log"
    calls = {"n": 0}

    def start():
        calls["n"] += 1
        log.write_text("error: AMFI blocked vphone-vm" if calls["n"] == 1 else "disk full")
        return _FakeProc(alive=False, returncode=137)

    runner = _runner(_FakeVphone(), tmp_path, [])
    with pytest.raises(RuntimeError, match="disk full"):
        runner._boot_detached(start, log_path=log)
