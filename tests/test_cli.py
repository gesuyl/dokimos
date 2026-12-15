import json
from pathlib import Path

import pytest

import dokimos
from dokimos.cli import build_parser, main
from dokimos.host.preflight import CheckResult, PreflightReport
from dokimos.pipeline.run import RunOutcome


def _subcommands() -> set[str]:
    parser = build_parser()
    action = next(a for a in parser._actions if getattr(a, "dest", None) == "command")
    return set(action.choices)


def _outcome(tmp_path: Path, vm_name: str | None) -> RunOutcome:
    return RunOutcome(
        run_dir=tmp_path / "r",
        manifest_path=tmp_path / "m",
        report_path=tmp_path / "rep",
        findings_path=tmp_path / "f",
        vm_name=vm_name,
    )


def test_version_flag_reports_package_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["--version"])
    assert excinfo.value.code == 0
    assert dokimos.__version__ in capsys.readouterr().out


def test_parser_exposes_the_2x_surface_only():
    names = _subcommands()
    assert {"preflight", "intake", "run", "decrypt", "coverage", "mcp", "vm", "mitm"} <= names
    assert {"env", "install", "attach"}.isdisjoint(names), "1.x commands retired"


def test_vm_create_parses_its_options():
    args = build_parser().parse_args(["vm", "create", "Durian", "--bundle", "2.19.0", "--recreate"])
    assert args.command == "vm" and args.vm_command == "create"
    assert args.name == "Durian" and args.bundle == "2.19.0" and args.recreate


def test_vm_exposes_status_setup_prefetch_and_create():
    top = next(a for a in build_parser()._actions if getattr(a, "dest", None) == "command")
    vm = top.choices["vm"]
    sub = next(a for a in vm._actions if getattr(a, "dest", None) == "vm_command")
    assert set(sub.choices) == {"status", "setup", "prefetch", "create"}


def test_mitm_exposes_stop():
    top = next(a for a in build_parser()._actions if getattr(a, "dest", None) == "command")
    mitm = top.choices["mitm"]
    sub = next(a for a in mitm._actions if getattr(a, "dest", None) == "mitm_command")
    assert set(sub.choices) == {"stop"}


def test_mitm_stop_reports_stopped_pids(monkeypatch, capsys):
    from dokimos.net import process as proc_mod

    monkeypatch.setattr(proc_mod, "stop_mitm", lambda: [222])
    assert main(["mitm", "stop"]) == 0
    assert "222" in capsys.readouterr().out


def test_mitm_stop_reports_when_nothing_runs(monkeypatch, capsys):
    from dokimos.net import process as proc_mod

    monkeypatch.setattr(proc_mod, "stop_mitm", lambda: [])
    assert main(["mitm", "stop"]) == 0
    assert "no Dokimos mitmproxy" in capsys.readouterr().out


def _patch_bundle(monkeypatch, tmp_path: Path) -> Path:
    """Point the vm commands at a bundle that exists on disk (no VphoneCLI probing)."""
    bundle = tmp_path / "VPhone.bundle"
    macos = bundle / "Contents" / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    # `_vphone_cli` tests the executable, not just the bundle dir: seed it.
    (macos / "vphone-cli").write_text("#!/bin/sh\n")
    monkeypatch.setattr(
        "dokimos.env.vphone2.bundle.bundle_path", lambda version, *, root=None: bundle
    )
    return bundle


def test_vm_setup_provisions_without_a_machine(monkeypatch, capsys):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    seen: dict = {}
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.provision_host",
        lambda **kw: (
            seen.update(kw)
            or ProvisionReport(
                (
                    TierOutcome("bundle", True, "bundle 2.19.0 at /x"),
                    TierOutcome("host-policy", True, "host admitted; preflight passed"),
                )
            )
        ),
    )
    assert main(["vm", "setup", "--bundle", "2.19.0"]) == 0
    assert seen["bundle_version"] == "2.19.0"
    out = capsys.readouterr().out
    assert "host policy" in out and "host is ready" in out


def test_vm_setup_stops_when_host_policy_is_blocked(monkeypatch, capsys):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.provision_host",
        lambda **kw: ProvisionReport(
            (TierOutcome("host-policy", False, "host policy failed", "sudo escalator allow"),)
        ),
    )
    assert main(["vm", "setup"]) == 1
    assert "blocked at host-policy" in capsys.readouterr().err


def test_vm_status_reports_and_exits_nonzero_when_blocked(monkeypatch, capsys):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.host_status",
        lambda **kw: ProvisionReport(
            (TierOutcome("bundle", False, "bundle 2.19.0 is not installed", "run `vm setup`"),)
        ),
    )
    monkeypatch.setattr(
        "dokimos.env.vphone2.bundle.bundle_path",
        lambda version, *, root=None: Path("/nonexistent/VPhone.bundle"),
    )
    assert main(["vm", "status", "Durian"]) == 1
    out = capsys.readouterr().out
    assert "bundle" in out and "not installed" in out


def test_vm_status_verifies_the_bundle_by_default(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.host_status",
        lambda **kw: ProvisionReport((TierOutcome("bundle", True, "bundle 2.19.0 at /x"),)),
    )
    bundle = _patch_bundle(monkeypatch, tmp_path)
    armed: list[str] = []
    monkeypatch.setattr(
        "dokimos.env.vphone2.host_policy.arm_amfi",
        lambda b, cli: armed.append(str(b)) or "preflight passed",
    )

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            self.bundle = bundle

        def machine(self, name):
            return None

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    assert main(["vm", "status", "Durian"]) == 1  # machine missing
    assert armed == [str(bundle)]  # the AMFI arm re-armed the allowlist
    assert "host verify" in capsys.readouterr().out


def test_vm_status_no_verify_is_read_only(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.host_status",
        lambda **kw: ProvisionReport((TierOutcome("bundle", True, "bundle 2.19.0 at /x"),)),
    )
    _patch_bundle(monkeypatch, tmp_path)
    calls: list[str] = []
    monkeypatch.setattr(
        "dokimos.env.vphone2.host_policy.arm_amfi",
        lambda b, cli: calls.append(str(b)),  # pragma: no cover - must not run
    )

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return None

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    main(["vm", "status", "Durian", "--no-verify"])
    assert calls == []


def test_vm_status_host_verify_row_fails_when_amfi_stays_blocked(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.errors import Vphone2Error
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.host_status",
        lambda **kw: ProvisionReport((TierOutcome("bundle", True, "bundle 2.19.0 at /x"),)),
    )
    _patch_bundle(monkeypatch, tmp_path)

    def blocked(b, cli):
        raise Vphone2Error(
            "AMFI still blocks vphone-vm after arming", diagnosis="AMFI blocked vphone-vm"
        )

    monkeypatch.setattr("dokimos.env.vphone2.host_policy.arm_amfi", blocked)

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return None

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    assert main(["vm", "status", "Durian"]) == 1  # machine missing AND the arm failed
    out = capsys.readouterr().out
    assert "host verify" in out and "AMFI arm failed" in out


def test_vm_create_arms_before_booting_a_stopped_machine(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.machine import Machine
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.provision_host",
        lambda **kw: ProvisionReport(
            (
                TierOutcome("bundle", True, "bundle 2.19.0 at /x"),
                TierOutcome("host-policy", True, "host admitted"),
            )
        ),
    )
    _patch_bundle(monkeypatch, tmp_path)
    order: list[str] = []

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return Machine(name=name, state="stopped")

        def vm_launch_detached(self, name, *, log_path):
            order.append("launch")

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    monkeypatch.setattr(
        "dokimos.env.vphone2.host_policy.arm_amfi",
        lambda b, cli: order.append("arm") or "clean preflight",
    )
    monkeypatch.setattr("dokimos.cli._wait_for_vphoned", lambda cfg, name, **kw: True)

    assert main(["vm", "create", "Durian"]) == 0
    assert order == ["arm", "launch"]  # arm immediately before the lifecycle boot
    assert "is ready" in capsys.readouterr().out


def test_decrypt_arms_before_booting_a_stopped_machine(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.machine import Machine

    _patch_bundle(monkeypatch, tmp_path)
    order: list[str] = []

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return Machine(name=name, state="stopped")

        def vm_launch_detached(self, name, *, log_path):
            order.append("launch")

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    monkeypatch.setattr(
        "dokimos.env.vphone2.host_policy.arm_amfi",
        lambda b, cli: order.append("arm") or "clean preflight",
    )
    monkeypatch.setattr("dokimos.cli._wait_for_vphoned", lambda cfg, name, **kw: False)

    out = tmp_path / "decrypted"
    assert main(["decrypt", "--vm", "Durian", "--bundle", "com.x", "-o", str(out)]) == 1
    assert order == ["arm", "launch"]  # armed before the detached boot
    assert "did not come up" in capsys.readouterr().err


def test_vphone_cli_requires_the_executable_not_just_the_bundle_dir(monkeypatch, tmp_path):
    from dokimos.cli import _vphone_cli
    from dokimos.config import DokimosConfig

    bundle = tmp_path / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)  # dir present, binary absent
    monkeypatch.setattr(
        "dokimos.env.vphone2.bundle.bundle_path", lambda version, *, root=None: bundle
    )
    assert _vphone_cli(DokimosConfig(bundle_version="2.19.0")) is None


def test_vm_create_provisions_and_creates_the_machine(monkeypatch, capsys, tmp_path):
    from dokimos.env.vphone2.create import CreateResult
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    seen: dict = {}
    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.provision_host",
        lambda **kw: (
            seen.update(kw)
            or ProvisionReport(
                (
                    TierOutcome("bundle", True, "bundle 2.19.0 at /x"),
                    TierOutcome("host-policy", True, "host admitted"),
                )
            )
        ),
    )
    _patch_bundle(monkeypatch, tmp_path)

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            self.bundle = bundle
            self.library_root = library_root

        def machine(self, name):
            return None

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)

    run_kwargs: dict = {}

    class _Runner:
        def __init__(self, cli, *, bundle, library_root, live=None):
            self.cli = cli

        def run(self, name, **kw):
            run_kwargs.update(name=name, **kw)
            return CreateResult(True, "b3f8db4030e3", None, "", 1.0)

    monkeypatch.setattr("dokimos.env.vphone2.create.CreateRunner", _Runner)
    monkeypatch.setattr("dokimos.cli._wait_for_vphoned", lambda cfg, name, **kw: True)
    assert main(["vm", "create", "Durian"]) == 0
    assert seen["bundle_version"] == "2.19.0"
    assert seen["repo"] == "Lakr233/vphone-cli" and "asset_url" in seen
    assert run_kwargs["name"] == "Durian"
    assert run_kwargs["iphone_source"] and run_kwargs["cloudos_source"]
    assert run_kwargs["device"] == "iPhone17,3"
    assert "Durian" in capsys.readouterr().out


def test_vm_create_stops_when_provisioning_is_blocked(monkeypatch, capsys):
    from dokimos.env.vphone2.provision import ProvisionReport, TierOutcome

    monkeypatch.setattr(
        "dokimos.env.vphone2.provision.provision_host",
        lambda **kw: ProvisionReport(
            (TierOutcome("host-policy", False, "host policy failed", "re-arm"),)
        ),
    )
    assert main(["vm", "create", "Durian"]) == 1
    assert "blocked at host-policy" in capsys.readouterr().err


def test_library_root_prefers_config_then_follows_the_vphone_root():
    from dokimos.cli import _library_root
    from dokimos.config import DokimosConfig

    custom = DokimosConfig(library_root=Path("/lib/custom"), vphone_root=Path("/opt/vphone"))
    assert _library_root(custom) == Path("/lib/custom")
    followed = DokimosConfig(library_root=None, vphone_root=Path("/opt/vphone"))
    assert _library_root(followed) == Path("/opt/vphone/machines")


def test_vm_cli_and_wait_resolve_the_same_machine_root(monkeypatch, tmp_path):
    # The bug: `vm create` built via library_root while the wait polled
    # vphone_root/machines, so with an override the machine was never found.
    from dokimos.cli import _library_root, _vphone_cli, _wait_for_vphoned
    from dokimos.config import DokimosConfig
    from dokimos.env.vphone2 import rpc as rpc_mod
    from dokimos.env.vphone2 import session as session_mod

    _patch_bundle(monkeypatch, tmp_path)
    created: dict = {}

    class _Cli:
        def __init__(self, bundle, *, library_root, **_kwargs):
            created["library_root"] = library_root

    monkeypatch.setattr("dokimos.env.vphone2.vphone.VphoneCLI", _Cli)
    polled: dict = {}

    class _Rpc:
        def __init__(self, path, timeout=None):
            polled["path"] = path

    monkeypatch.setattr(rpc_mod, "VphonedRPC", _Rpc)
    monkeypatch.setattr(session_mod, "wait_for_guest", lambda rpc, timeout=None: True)

    cfg = DokimosConfig(library_root=tmp_path / "custom", vphone_root=tmp_path / "vphone")
    _vphone_cli(cfg)
    assert _wait_for_vphoned(cfg, "Durian") is True
    expect = tmp_path / "custom"
    assert created["library_root"] == expect == _library_root(cfg)
    assert polled["path"] == expect / "Durian" / "vphone.sock"

    followed = DokimosConfig(library_root=None, vphone_root=tmp_path / "vphone")
    assert _library_root(followed) == tmp_path / "vphone" / "machines"


def test_session_for_uses_the_resolved_library_root(monkeypatch, tmp_path):
    from dokimos.config import DokimosConfig
    from dokimos.pipeline import drive2

    seen: dict = {}

    class _Rpc:
        def __init__(self, path, timeout=None):
            seen["path"] = path

    monkeypatch.setattr(drive2, "VphonedRPC", _Rpc)
    cfg = DokimosConfig(library_root=None, vphone_root=tmp_path / "vphone")
    drive2.session_for("Durian", cfg)
    assert seen["path"] == tmp_path / "vphone" / "machines" / "Durian" / "vphone.sock"


def test_unknown_command_exits_nonzero(capsys):
    assert main(["nope"]) == 2


def test_main_returns_130_on_interrupt(monkeypatch, capsys):
    def boom(json_out):
        raise KeyboardInterrupt

    monkeypatch.setattr("dokimos.cli._cmd_preflight", boom)
    assert main(["preflight"]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_preflight_renders_and_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    assert main(["preflight"]) == 0
    assert "arch" in capsys.readouterr().out


def test_preflight_blocked_exit_one(monkeypatch, capsys):
    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: PreflightReport((CheckResult("arch", "fail", "x", "fix it"),)),
    )
    assert main(["preflight"]) == 1


def test_preflight_forwards_frida_deep(monkeypatch, capsys):
    seen: dict = {}
    monkeypatch.setattr(
        "dokimos.cli.run_preflight",
        lambda **kw: seen.update(kw) or PreflightReport((CheckResult("arch", "pass", "arm64"),)),
    )
    main(["preflight"])
    assert seen.get("frida_deep") is False  # config default; the probe gates on it


def test_intake_command_prints_json(monkeypatch, capsys, tmp_path):
    from dokimos.intake.provenance import Provenance

    monkeypatch.setattr(
        "dokimos.cli.inspect_ipa", lambda ipa, runner: Provenance("dev", 0, "com.x", None, "")
    )
    ipa = tmp_path / "a.ipa"
    ipa.write_bytes(b"x")
    assert main(["intake", str(ipa)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["bundle_id"] == "com.x" and payload["supported"] is True


def test_run_static_only_forwards(monkeypatch, capsys, tmp_path):
    seen: dict = {}
    monkeypatch.setattr(
        "dokimos.cli.run_assessment",
        lambda ipa, cfg, **kw: seen.update(kw) or _outcome(tmp_path, None),
    )
    ipa = tmp_path / "a.ipa"
    ipa.write_bytes(b"x")
    assert main(["run", "--static-only", str(ipa)]) == 0
    assert seen["static_only"] is True and seen["vm_name"] is None


def test_run_full_keeps_the_machine(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        "dokimos.cli.run_assessment", lambda ipa, cfg, **kw: _outcome(tmp_path, "Durian")
    )
    ipa = tmp_path / "a.ipa"
    ipa.write_bytes(b"x")
    assert main(["run", "--vm", "Durian", str(ipa)]) == 0
    assert "Durian" in capsys.readouterr().out


def test_run_control_flag_forwards(monkeypatch, tmp_path):
    seen: dict = {}

    def fake(ipa, cfg, **kw):
        seen["control"] = cfg.control
        return _outcome(tmp_path, "Durian")

    monkeypatch.setattr("dokimos.cli.run_assessment", fake)
    ipa = tmp_path / "a.ipa"
    ipa.write_bytes(b"x")
    main(["run", str(ipa)])
    assert seen["control"] == "2x"


def test_coverage_subcommand_prints_matrix(capsys):
    assert main(["coverage"]) == 0
    assert "MASTG" in capsys.readouterr().out or "coverage" in capsys.readouterr().out.lower()
