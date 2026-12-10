from pathlib import Path

import pytest

from dokimos.config import load_config, mitm_confdir


def test_proxy_confdir_parses_from_toml(tmp_path):
    (tmp_path / "dokimos.toml").write_text('[proxy]\nconfdir = "/opt/dokimos/mitm"\n')
    cfg = load_config(tmp_path / "dokimos.toml")
    assert cfg.proxy.confdir == Path("/opt/dokimos/mitm")  # string -> Path, never a str
    assert mitm_confdir(cfg) == Path("/opt/dokimos/mitm")


def test_mitm_confdir_defaults_to_dokimos_owned_state(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg = load_config(tmp_path / "nonexistent.toml")
    assert cfg.proxy.confdir is None
    assert mitm_confdir(cfg) == tmp_path / ".dokimos" / "mitm"


def test_defaults_without_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VPHONE_ROOT", raising=False)
    cfg = load_config()
    assert cfg.golden_name == "dokimos-golden"
    assert cfg.variant == "jb" and cfg.frida_deep is False
    assert cfg.install_route == "auto"
    assert cfg.ssh.port == 22222 and cfg.ssh.user == "mobile"
    assert cfg.proxy.control_port == 8797
    assert cfg.vphone_root == Path.home() / ".vphone"
    assert cfg.drive_steps == (), (
        "no [[drive.steps]] tables means no drive plan (default applied later)"
    )


def test_drive_steps_parse_send_action_and_call(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text(
        "[[drive.steps]]\n"
        'action = "send-action"\n'
        'selector = "menuTapped:"\n'
        "\n"
        "[[drive.steps]]\n"
        'action = "call"\n'
        'selector = "refreshAll"\n'
        'target = "AppDelegate"\n'
        "index = 2\n"
    )
    cfg = load_config()
    assert cfg.drive_steps[0].action == "send-action"
    assert cfg.drive_steps[0].selector == "menuTapped:"
    assert cfg.drive_steps[0].target is None
    assert cfg.drive_steps[1].action == "call"
    assert cfg.drive_steps[1].selector == "refreshAll"
    assert cfg.drive_steps[1].target == "AppDelegate"
    assert cfg.drive_steps[1].index == 2


def test_drive_steps_parse_discover(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text('[[drive.steps]]\naction = "discover"\n')
    steps = load_config().drive_steps
    assert steps[0].action == "discover" and steps[0].selector is None


def test_drive_steps_require_a_selector_for_action_steps(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text('[[drive.steps]]\naction = "call"\n')
    with pytest.raises(ValueError, match="non-empty selector"):
        load_config()


def test_drive_steps_tap_needs_no_prior_screenshot(tmp_path, monkeypatch):
    # A fractional tap resolves against the panel constant — no screenshot step
    # is required (screenshots are evidence, not an oracle).
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text('[[drive.steps]]\naction = "tap"\nx = 0.5\ny = 0.5\n')
    steps = load_config().drive_steps
    assert steps[0].action == "tap" and steps[0].x == 0.5


def test_toml_deep_merge(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text(
        '[ssh]\nuser = "root"\nport = 22222\n\n[proxy]\nlisten_port = 8888\n'
    )
    cfg = load_config()
    assert cfg.ssh.user == "root"  # overridden
    assert cfg.ssh.password == "alpine"  # default preserved
    assert cfg.proxy.listen_port == 8888
    assert cfg.proxy.control_port == 8797  # untouched section keeps defaults


def test_vphone_root_env_override(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VPHONE_ROOT", "/opt/vphone")
    cfg = load_config()
    assert cfg.vphone_root == Path("/opt/vphone")


def test_bundle_version_pin_defaults_to_validated():
    cfg = load_config()
    assert cfg.bundle_version_pin is not None
    assert cfg.bundle_version_pin == "2.19.0"


def test_sast_exclude_config(tmp_path):
    (tmp_path / "dokimos.toml").write_text('[sast]\nexclude = ["Vendor", "ThirdParty"]\n')
    cfg = load_config(tmp_path / "dokimos.toml")
    assert cfg.sast_exclude == ("Vendor", "ThirdParty")
    assert load_config(tmp_path / "nonexistent.toml").sast_exclude == ()


def test_agent_ceilings_config(tmp_path):
    (tmp_path / "dokimos.toml").write_text(
        "[agent]\nrun_max_reads = 10\nrun_max_taps = 5\nrun_wall_secs = 60\n"
    )
    cfg = load_config(tmp_path / "dokimos.toml")
    assert (cfg.agent_run_max_reads, cfg.agent_run_max_taps, cfg.agent_run_wall_secs) == (10, 5, 60)
    defaults = load_config(tmp_path / "nonexistent.toml")
    assert defaults.agent_run_max_reads == 400


def test_guest_state_defaults_to_poll(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VPHONE_ROOT", raising=False)
    assert load_config().guest_state == "poll"


def test_guest_state_parses_and_validates(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dokimos.toml").write_text('guest_state = "stream"\n')
    assert load_config().guest_state == "stream"
    (tmp_path / "dokimos.toml").write_text('guest_state = "auto"\n')
    assert load_config().guest_state == "auto"
    (tmp_path / "dokimos.toml").write_text('guest_state = "udp"\n')
    with pytest.raises(ValueError, match="guest_state"):
        load_config()


def test_control_defaults_to_2x_and_rejects_retired_1x(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load_config().control == "2x"

    (tmp_path / "dokimos.toml").write_text('control = "1x"\n')
    with pytest.raises(ValueError):
        load_config()  # the 1.x substrate was retired

    (tmp_path / "dokimos.toml").write_text('control = "bogus"\n')
    with pytest.raises(ValueError):
        load_config()
