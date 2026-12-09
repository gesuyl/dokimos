import subprocess

import pytest

import dokimos
from dokimos.cli import build_parser, main
from dokimos.config import DokimosConfig
from dokimos.env.guest import GuestError
from dokimos.env.provisioning import ProvisioningError
from dokimos.env.ssh import SshError
from dokimos.env.vphone_cli import VmReport, VphoneError
from dokimos.host.preflight import CheckResult, PreflightReport
from dokimos.pipeline.install import InstallOutcome
from tests.host.test_probes import FakeRunner, _out


def test_version_flag_reports_package_version(capsys):
    assert main(["--version"]) == 0
    out = capsys.readouterr().out.strip()
    assert out == dokimos.__version__


def test_console_script_installed():
    result = subprocess.run(["dokimos", "--version"], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == dokimos.__version__


def test_parser_exposes_preflight_subcommand():
    parser = build_parser()
    args = parser.parse_args(["preflight"])
    assert args.command == "preflight"


def test_parser_exposes_env_subcommands():
    parser = build_parser()
    args = parser.parse_args(["env", "clone", "demoapp"])
    assert (args.command, args.env_command, args.app_label) == ("env", "clone", "demoapp")
    assert parser.parse_args(["env", "ensure"]).env_command == "ensure"
    assert parser.parse_args(["env", "verify"]).env_command == "verify"
    assert parser.parse_args(["env", "list"]).env_command == "list"
    clean = parser.parse_args(["env", "clean", "--include-golden"])
    assert clean.env_command == "clean" and clean.include_golden is True
    assert parser.parse_args(["env", "clean"]).include_golden is False


def test_parser_env_clean_runs_flags():
    parser = build_parser()
    args = parser.parse_args(["env", "clean", "--runs", "--keep", "5", "--dry-run"])
    assert args.runs is True and args.keep == 5 and args.dry_run is True
    default = parser.parse_args(["env", "clean"])
    assert default.runs is False and default.keep == 30 and default.dry_run is False


@pytest.mark.parametrize("include_golden", [False, True])
def test_env_clean_dry_run_never_stops_or_deletes_vms(monkeypatch, capsys, include_golden):
    from types import SimpleNamespace

    import dokimos.cli as cli

    cfg = DokimosConfig()
    vm_names = ("assess-example", cfg.golden_name, "unrelated")
    vphone = SimpleNamespace(vm_list=lambda: [SimpleNamespace(name=name) for name in vm_names])
    monkeypatch.setattr(cli, "VphoneCLI", lambda **kwargs: vphone)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    args = ["env", "clean", "--dry-run"]
    expected = ["would remove assess-example"]
    if include_golden:
        args.append("--include-golden")
        expected.append(f"would remove {cfg.golden_name}")
    assert cli.main(args) == 0
    assert capsys.readouterr().out.splitlines() == expected


def test_env_clean_runs_reports_busy_store(monkeypatch, capsys, tmp_path):
    import dokimos.cli as cli
    from dokimos.evidence.store import RunStore

    monkeypatch.setattr(cli, "runs_root", lambda: tmp_path)
    store = RunStore(tmp_path)
    with store.activity():
        run = store.create("example")
        assert cli.main(["env", "clean", "--runs", "--keep", "0"]) == 1
        assert run.root.is_dir()
    assert "Run storage is busy" in capsys.readouterr().err


def test_unknown_command_exits_nonzero():
    assert main(["nope"]) == 2


def test_preflight_command_renders_text_and_exit_code(monkeypatch, capsys):
    import dokimos.cli as cli

    report = PreflightReport(
        (CheckResult("arch", "pass", "arm64"), CheckResult("sip", "fail", "enabled", "fix"))
    )
    monkeypatch.setattr(cli, "run_preflight", lambda **kwargs: report)
    assert cli.main(["preflight"]) == 1
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "sip" in out


def test_preflight_json_flag(monkeypatch, capsys):
    import json

    import dokimos.cli as cli

    report = PreflightReport((CheckResult("arch", "pass", "arm64"),))
    monkeypatch.setattr(cli, "run_preflight", lambda **kwargs: report)
    assert cli.main(["preflight", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "ok"


def test_preflight_wires_config_pin_into_vphone_cli_warn(monkeypatch, capsys):
    """The config pin must reach run_preflight (cli.py never passed it before):
    through an injected runner, a mismatched brew version WARNs the vphone-cli row."""
    import json
    import shutil

    import dokimos.cli as cli

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(
        shutil, "which", lambda name, path=None: {"vphone-cli": "vphone-cli"}.get(name)
    )
    runner = FakeRunner(
        {
            **_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64"),
            **_out(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], ""),
            **_out(["/usr/sbin/system_profiler", "SPHardwareDataType"], "Model Name: Mac14,2"),
            **_out(["/usr/bin/sw_vers", "-productVersion"], "15.2"),
            **_out(["vphone-cli", "--help"], "usage: vphone-cli"),
            **_out(["brew", "list", "--cask", "--versions"], "vphone-cli 1.0.13\nmitmproxy 1.0"),
        }
    )
    assert cli._cmd_preflight(True, runner=runner) == 0
    rows = {r["name"]: r for r in json.loads(capsys.readouterr().out)["results"]}
    assert rows["vphone-cli"]["status"] == "warn"
    assert "pin expects 1.0.12" in rows["vphone-cli"]["detail"]


def test_intake_command_prints_json(monkeypatch, capsys, tmp_path):
    import json

    import dokimos.cli as cli
    from dokimos.intake.provenance import Provenance

    prov = Provenance(kind="dev", cryptid=0, bundle_id="com.example.demo", profile=None, notes="")
    monkeypatch.setattr(cli, "inspect_ipa", lambda path, runner: prov)
    assert cli.main(["intake", str(tmp_path / "app.ipa")]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["kind"] == "dev"


class _NoopVphoneCli:
    """Test double for the CLI-level VphoneCLI seam (constructor never fails)."""

    def __init__(self, *args, **kwargs):
        pass


@pytest.mark.parametrize("export", [False, True])
def test_env_ensure_success_prints_golden(monkeypatch, capsys, export):
    import dokimos.cli as cli

    exports = []

    def ensure(vphone, cfg, *, export=False):
        exports.append(export)
        return VmReport(name="dokimos-golden", ios_version="26.1", variant="jb")

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", _NoopVphoneCli)
    monkeypatch.setattr(cli, "ensure_golden", ensure)
    args = ["env", "ensure"]
    if export:
        args.append("--export")
    assert cli.main(args) == 0
    assert exports == [export]
    out = capsys.readouterr().out
    assert "golden ready: dokimos-golden" in out and "ios=26.1" in out


@pytest.mark.parametrize(
    "error_cls",
    [VphoneError, GuestError, ProvisioningError, SshError],
    ids=["vphone", "guest", "provisioning", "ssh"],
)
def test_env_diagnosed_errors_abort_instead_of_traceback(monkeypatch, capsys, error_cls):
    """F1: env-layer errors carry a `diagnosis` — the CLI must surface it, exit 1."""
    import dokimos.cli as cli

    def boom(vphone, cfg, *, export=False):
        raise error_cls("vm create exited 1", diagnosis="re-run `dokimos preflight`")

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", _NoopVphoneCli)
    monkeypatch.setattr(cli, "ensure_golden", boom)
    assert cli.main(["env", "ensure"]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: vm create exited 1" in err
    assert "re-run `dokimos preflight`" in err


def test_env_verify_ok_prints_contract(monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.env.golden import GoldenReport

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", _NoopVphoneCli)
    monkeypatch.setattr(
        cli,
        "launch_and_verify_golden",
        lambda vphone, cfg: GoldenReport(True, "0.1.0", 1, True),
    )
    assert cli.main(["env", "verify"]) == 0
    assert "golden contract OK" in capsys.readouterr().out


def test_env_verify_failure_lists_problems(monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.env.golden import GoldenReport

    report = GoldenReport(False, None, None, False, ("supervisor is not listening on :29100",))
    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", _NoopVphoneCli)
    monkeypatch.setattr(cli, "launch_and_verify_golden", lambda vphone, cfg: report)
    assert cli.main(["env", "verify"]) == 1
    err = capsys.readouterr().err
    assert "golden contract FAILED" in err
    assert "not listening" in err


def test_env_clone_diagnosed_error_aborts(monkeypatch, capsys, tmp_path):
    import dokimos.cli as cli

    def no_route(vphone, cfg, label, run_logs):
        raise GuestError("guest IP never resolved", diagnosis="inspect the vm-launch log")

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", _NoopVphoneCli)
    monkeypatch.setattr(cli, "clone_for_assessment", no_route)
    assert cli.main(["env", "clone", "demoapp"]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: guest IP never resolved" in err
    assert "inspect the vm-launch log" in err


def _install_cli_stubs(monkeypatch, tmp_path, *, vphone_cls, outcome):
    import dokimos.cli as cli
    import dokimos.pipeline.install as pipeline

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", vphone_cls)
    monkeypatch.setattr(
        pipeline,
        "run_install",
        lambda ipa, cfg, vm_name=None, allow_unsigned=False, reuse_template=False: outcome,
    )
    return tmp_path / "Demo.ipa"


def _install_outcome(tmp_path):
    return InstallOutcome(
        run_dir=tmp_path / "runs" / "run-1",
        manifest_path=tmp_path / "runs" / "run-1" / "manifest.json",
        vm_name="assess-demo-1",
        guest_ip="192.168.64.23",
        traffic_verified=True,
    )


def test_install_clean_stops_and_deletes_assessment_vm(monkeypatch, capsys, tmp_path):
    """F2: --clean must actually stop+delete the VM named in the outcome."""
    import dokimos.cli as cli

    calls = []

    class CleanableVphoneCli:
        def __init__(self, *args, **kwargs):
            calls.append(("init",))

        def vm_stop(self, name):
            calls.append(("stop", name))

        def vm_delete(self, name):
            calls.append(("delete", name))

    ipa = _install_cli_stubs(
        monkeypatch, tmp_path, vphone_cls=CleanableVphoneCli, outcome=_install_outcome(tmp_path)
    )
    assert cli.main(["install", str(ipa), "--clean"]) == 0
    assert ("stop", "assess-demo-1") in calls
    assert ("delete", "assess-demo-1") in calls
    out = capsys.readouterr().out
    assert "assess-demo-1" in out
    assert "kept alive for attach" not in out


def test_install_default_keeps_vm_for_attach(monkeypatch, capsys, tmp_path):
    import dokimos.cli as cli

    calls = []

    class CleanableVphoneCli:
        def __init__(self, *args, **kwargs):
            calls.append(("init",))

        def vm_stop(self, name):
            calls.append(("stop", name))

        def vm_delete(self, name):
            calls.append(("delete", name))

    ipa = _install_cli_stubs(
        monkeypatch, tmp_path, vphone_cls=CleanableVphoneCli, outcome=_install_outcome(tmp_path)
    )
    assert cli.main(["install", str(ipa)]) == 0
    assert calls == [], "no VM teardown may happen without --clean"
    out = capsys.readouterr().out
    assert "assess-demo-1" in out
    assert "kept alive for attach" in out


def test_install_clean_failure_reports_diagnosis(monkeypatch, capsys, tmp_path):
    """The --clean teardown talks to vphone-cli: its VphoneError must not traceback."""
    import dokimos.cli as cli

    class UnstoppableVphoneCli:
        def __init__(self, *args, **kwargs):
            pass

        def vm_stop(self, name):
            raise VphoneError(f"vm stop {name} failed", diagnosis="VM already stopped?")

        def vm_delete(self, name):
            raise AssertionError("vm_stop failed first — delete must not run")

    ipa = _install_cli_stubs(
        monkeypatch, tmp_path, vphone_cls=UnstoppableVphoneCli, outcome=_install_outcome(tmp_path)
    )
    assert cli.main(["install", str(ipa), "--clean"]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: vm stop assess-demo-1 failed" in err
    assert "VM already stopped?" in err


def test_install_aborted_prints_diagnosis_to_stderr(monkeypatch, capsys, tmp_path):
    import dokimos.cli as cli
    import dokimos.pipeline.install as pipeline
    from dokimos.pipeline.install import InstallAborted

    def blocked(ipa, cfg, vm_name=None, allow_unsigned=False, reuse_template=False):
        raise InstallAborted(
            "Store.ipa is appstore — unsupported", diagnosis="FairPlay-encrypted executable"
        )

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(pipeline, "run_install", blocked)
    assert cli.main(["install", str(tmp_path / "Store.ipa")]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: Store.ipa is appstore — unsupported" in err
    assert "FairPlay-encrypted executable" in err


def test_run_static_only_command(tmp_path, monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.pipeline.run import RunOutcome

    ipa = tmp_path / "app.ipa"
    ipa.write_bytes(b"x")
    outcome = RunOutcome(
        run_dir=tmp_path,
        manifest_path=tmp_path / "m",
        report_path=tmp_path / "r",
        findings_path=tmp_path / "f",
        vm_name=None,
    )
    monkeypatch.setattr(cli, "run_assessment", lambda *a, **k: outcome)
    assert cli.main(["run", str(ipa), "--static-only"]) == 0
    assert "report" in capsys.readouterr().out


def test_run_source_flag_forwards(tmp_path, monkeypatch):
    import dokimos.cli as cli
    from dokimos.pipeline.run import RunOutcome

    captured = {}

    def fake_run(ipa, config, **kw):
        captured.update(kw)
        return RunOutcome(
            run_dir=tmp_path,
            manifest_path=tmp_path / "m",
            report_path=tmp_path / "r",
            findings_path=tmp_path / "f",
            vm_name=None,
        )

    monkeypatch.setattr(cli, "run_assessment", fake_run)
    ipa = tmp_path / "app.ipa"
    ipa.write_bytes(b"x")
    src = tmp_path / "checkout"
    src.mkdir()
    assert cli.main(["run", str(ipa), "--static-only", "--source", str(src)]) == 0
    assert captured["source"] == src


def test_run_full_path_clean_stops_and_deletes_vm(tmp_path, monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.pipeline.run import RunOutcome

    calls = []

    class CleanableVphoneCli:
        def __init__(self, *args, **kwargs):
            pass

        def vm_stop(self, name):
            calls.append(("stop", name))

        def vm_delete(self, name):
            calls.append(("delete", name))

    outcome = RunOutcome(
        run_dir=tmp_path,
        manifest_path=tmp_path / "m",
        report_path=tmp_path / "r",
        findings_path=tmp_path / "f",
        vm_name="assess-demo-1",
    )
    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "VphoneCLI", CleanableVphoneCli)
    monkeypatch.setattr(cli, "run_assessment", lambda *a, **k: outcome)
    ipa = tmp_path / "Demo.ipa"
    ipa.write_bytes(b"x")
    assert cli.main(["run", str(ipa), "--clean"]) == 0
    assert ("stop", "assess-demo-1") in calls
    assert ("delete", "assess-demo-1") in calls
    out = capsys.readouterr().out
    assert "report" in out and "stopped and deleted" in out
    assert "kept alive for attach" not in out


def test_run_full_path_default_keeps_vm(tmp_path, monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.pipeline.run import RunOutcome

    outcome = RunOutcome(
        run_dir=tmp_path,
        manifest_path=tmp_path / "m",
        report_path=tmp_path / "r",
        findings_path=tmp_path / "f",
        vm_name="assess-demo-1",
    )
    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "run_assessment", lambda *a, **k: outcome)
    ipa = tmp_path / "Demo.ipa"
    ipa.write_bytes(b"x")
    assert cli.main(["run", str(ipa)]) == 0
    out = capsys.readouterr().out
    assert "assess-demo-1" in out and "kept alive for attach" in out


def test_coverage_subcommand_prints_matrix(capsys):
    import dokimos.cli as cli

    assert cli.main(["coverage"]) == 0
    out = capsys.readouterr().out
    assert "### MASVS-STORAGE" in out and "### Totals" in out


def test_attach_no_shell_prints_card_and_returns_zero(monkeypatch, capsys, tmp_path):
    import dokimos.cli as cli

    calls = []

    def fake_attach(target, config, *, shell=True, deps=None):
        calls.append((target, shell))
        print("== dokimos attach — assess-demo-1 (192.168.64.23) ==")
        return 0

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "attach", fake_attach)
    assert cli.main(["attach", str(tmp_path / "runs" / "assess-demo-1"), "--no-shell"]) == 0
    assert calls == [(str(tmp_path / "runs" / "assess-demo-1"), False)]
    assert "dokimos attach" in capsys.readouterr().out


def test_attach_abort_prints_diagnosis_and_returns_one(monkeypatch, capsys):
    import dokimos.cli as cli
    from dokimos.pipeline.attach import AttachAborted

    def boom(target, config, *, shell=True, deps=None):
        raise AttachAborted("assess-nope is not a dokimos VM", diagnosis="existing: assess-demo-1")

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "attach", boom)
    assert cli.main(["attach", "assess-nope"]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: assess-nope is not a dokimos VM" in err
    assert "existing: assess-demo-1" in err


def test_attach_env_error_prints_diagnosis_and_returns_one(monkeypatch, capsys):
    """The CLI belt: an unwrapped env-layer error from a future seam still
    prints ABORTED/diagnosis instead of a traceback (house policy)."""
    import dokimos.cli as cli

    def boom(target, config, *, shell=True, deps=None):
        raise VphoneError("vphone CLI failed", diagnosis="reinstall / check PATH")

    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    monkeypatch.setattr(cli, "attach", boom)
    assert cli.main(["attach", "assess-nope"]) == 1
    err = capsys.readouterr().err
    assert "ABORTED: vphone CLI failed" in err
    assert "reinstall / check PATH" in err


def test_app_template_cli_flags():
    parser = build_parser()
    prepare = parser.parse_args(["env", "prepare-app", "app.ipa", "--allow-unsigned"])
    assert prepare.env_command == "prepare-app" and prepare.allow_unsigned
    for cmd in ("install", "run"):
        assert parser.parse_args([cmd, "app.ipa", "--reuse-template"]).reuse_template
        assert not parser.parse_args([cmd, "app.ipa"]).reuse_template
        assert main([cmd, "app.ipa", "--reuse-template", "--vm", "assess-demo"]) == 2


def test_reuse_template_rejects_static_run(capsys):
    assert main(["run", "app.ipa", "--static-only", "--reuse-template"]) == 1
    assert "static-only" in capsys.readouterr().err


def test_template_commands_forward_the_opt_in(monkeypatch, capsys, tmp_path):
    from unittest.mock import Mock

    import dokimos.cli as cli
    import dokimos.pipeline.install as install
    from dokimos.pipeline.run import RunOutcome

    ipa = tmp_path / "Demo.ipa"
    prepare = Mock(return_value="app-template-digest")
    monkeypatch.setattr(install, "prepare_app_template", prepare)
    assert main(["env", "prepare-app", str(ipa), "--allow-unsigned"]) == 0
    assert prepare.call_args.args[0] == ipa
    assert prepare.call_args.kwargs == {"allow_unsigned": True}
    assert "app template ready: app-template-digest" in capsys.readouterr().out

    run_install = Mock(return_value=_install_outcome(tmp_path))
    monkeypatch.setattr(install, "run_install", run_install)
    assert main(["install", str(ipa), "--reuse-template"]) == 0
    assert run_install.call_args.kwargs["reuse_template"] is True

    run = Mock(return_value=RunOutcome(tmp_path, ipa, ipa, ipa, None))
    monkeypatch.setattr(cli, "run_assessment", run)
    assert main(["run", str(ipa), "--reuse-template"]) == 0
    assert run.call_args.kwargs["reuse_template"] is True
