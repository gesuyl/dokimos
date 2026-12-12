from __future__ import annotations

import pytest

from dokimos.env.vphone2.create import CreateRunner
from tests.env.vphone2._fakes import ok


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

    def fw_patch(self, name):
        self.calls.append("patch")

    def vm_launch_dfu(self, name):
        self.calls.append("dfu")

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
        return None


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


def test_boot_retries_once_after_rearming(tmp_path):
    cli = _FakeVphone()
    boot = {"n": 0}

    def launch():
        boot["n"] += 1
        if boot["n"] == 1:
            raise RuntimeError("error: AMFI blocked vphone-vm, so the VM could not start.")

    arms: list[str] = []
    runner = _runner(cli, tmp_path, arms)
    runner._boot(launch)  # first attempt blocked, re-arm, second ok
    assert boot["n"] == 2
    assert arms == ["arm", "arm"]  # arm before each attempt


def test_boot_reports_a_double_block(tmp_path):
    def launch():
        raise RuntimeError("error: AMFI blocked vphone-vm")

    runner = _runner(_FakeVphone(), tmp_path, [])
    with pytest.raises(RuntimeError, match="twice"):
        runner._boot(launch)


def test_boot_reraises_a_non_blocked_failure(tmp_path):
    def launch():
        raise RuntimeError("disk full")

    arms: list[str] = []
    runner = _runner(_FakeVphone(), tmp_path, arms)
    with pytest.raises(RuntimeError, match="disk full"):
        runner._boot(launch)
    assert arms == ["arm"]  # no retry for a non-block failure


def test_boot_reraises_a_non_blocked_second_failure(tmp_path):
    calls = {"n": 0}

    def launch():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("error: AMFI blocked vphone-vm")
        raise RuntimeError("disk full")

    runner = _runner(_FakeVphone(), tmp_path, [])
    with pytest.raises(RuntimeError, match="disk full"):
        runner._boot(launch)
