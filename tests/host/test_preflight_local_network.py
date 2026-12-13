from dokimos.host.preflight import _probe_local_network, _terminal_exempt
from dokimos.host.runner import CommandResult


class _Runner:
    """Answers the two commands the local-network probe issues."""

    def __init__(self, *, uid: str = "501", defaults_out: str = "", defaults_rc: int = 1):
        self.uid = uid
        self.defaults_out = defaults_out
        self.defaults_rc = defaults_rc

    def run(self, args, timeout=None):
        if args[-1] == "-u":
            return CommandResult(list(args), 0, self.uid + "\n", "")
        return CommandResult(list(args), self.defaults_rc, self.defaults_out, "")


def test_root_is_exempt():
    out = _probe_local_network(_Runner(uid="0"), frida_deep=True, terminal_exempt=False)
    assert out.status == "pass" and "root" in out.detail


def test_terminal_launch_is_exempt_even_in_frida_deep():
    out = _probe_local_network(_Runner(), frida_deep=True, terminal_exempt=True)
    assert out.status == "pass" and "Terminal/SSH" in out.detail


def test_configured_subnet_exemption_passes():
    runner = _Runner(
        defaults_out='AllowedEthernetLocalNetworkAddresses = (\n    "192.168.64.0/24"\n)'
    )
    out = _probe_local_network(runner, frida_deep=True, terminal_exempt=False)
    assert out.status == "pass" and "exemption configured" in out.detail


def test_default_path_passes_when_nothing_dials_the_guest():
    # Not root, not Terminal, no exemption — but Frida deep is off, so no
    # host-initiated connection to the subnet ever happens (UNIX socket control
    # plane + guest→host proxy). This must not degrade the host.
    out = _probe_local_network(_Runner(), frida_deep=False, terminal_exempt=False)
    assert out.status == "pass"
    assert "Frida deep mode is off" in out.detail


def test_frida_deep_warns_only_when_unexempt():
    out = _probe_local_network(_Runner(), frida_deep=True, terminal_exempt=False)
    assert out.status == "warn"
    assert "Frida deep" in out.detail
    assert "192.168.64.0/24" in (out.remediation or "")


def test_terminal_exempt_reads_the_launch_context(monkeypatch):
    for name in ("SSH_CONNECTION", "SSH_TTY", "TERM_PROGRAM"):
        monkeypatch.delenv(name, raising=False)
    assert not _terminal_exempt()
    monkeypatch.setenv("TERM_PROGRAM", "Apple_Terminal")
    assert _terminal_exempt()
