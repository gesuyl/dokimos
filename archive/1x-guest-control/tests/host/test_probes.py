import hashlib
import shutil

from dokimos.host import preflight
from dokimos.host.preflight import run_preflight
from dokimos.host.runner import CommandResult, LocalCommandRunner


class FakeRunner(LocalCommandRunner):
    """Replays canned outputs keyed by the full argv tuple; unknown argv succeeds empty."""

    def __init__(self, outputs: dict[tuple[str, ...], CommandResult]):
        self.outputs = outputs
        self.calls: list[list[str]] = []

    def run(self, args: list[str], timeout: float | None = None) -> CommandResult:
        self.calls.append(list(args))
        return self.outputs.get(tuple(args), CommandResult(list(args), 0, "", ""))


def _out(argv: list[str], stdout: str, rc: int = 0) -> dict[tuple[str, ...], CommandResult]:
    return {tuple(argv): CommandResult(list(argv), rc, stdout, "")}


def test_run_preflight_blocks_on_sip_enabled():
    runner = FakeRunner(
        {
            **_out(["/usr/sbin/system_profiler", "SPHardwareDataType"], "Model Name: Mac14,2"),
            **_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64"),
            **_out(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], ""),
            **_out(["/usr/bin/sw_vers", "-productVersion"], "15.2"),
            **_out(["/usr/bin/csrutil", "status"], "System Integrity Protection status: enabled."),
            **_out(
                ["/usr/bin/csrutil", "allow-research-guests", "status"],
                "Allow Research Guests status: disabled.",
            ),
        }
    )
    report = run_preflight(runner, vphone_binary="vphone-cli")
    names = {r.name: r for r in report.results}
    assert names["arch"].status == "pass"
    assert names["macos"].status == "pass"
    assert names["sip"].status == "fail"
    assert names["research-guests"].status == "fail"
    assert report.verdict == "blocked"


def test_nested_vm_fails_arch_probe():
    runner = FakeRunner(
        {
            **_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64"),
            **_out(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], "1"),
            **_out(["/usr/bin/csrutil", "status"], "System Integrity Protection status: disabled."),
            **_out(
                ["/usr/bin/csrutil", "allow-research-guests", "status"],
                "Allow Research Guests status: enabled.",
            ),
        }
    )
    report = run_preflight(runner)
    arch = {r.name: r for r in report.results}["arch"]
    assert arch.status == "fail"
    assert "nested VM host (kern.hv_vmm_present=1)" in arch.detail
    assert arch.remediation is not None
    assert "bare metal" in arch.remediation


def test_vphone_cli_launch_killed_by_amfi_is_fail():
    # returncode -9 == SIGKILL: the AMFI/entitlement kill vphone's preflight watches for
    runner = FakeRunner(
        {
            **_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64"),
            **_out(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], ""),
            **_out(["/usr/bin/csrutil", "status"], "System Integrity Protection status: disabled."),
            **_out(
                ["/usr/bin/csrutil", "allow-research-guests", "status"],
                "Allow Research Guests status: enabled.",
            ),
            **_out(["vphone-cli", "--help"], "", rc=-9),
        }
    )
    report = run_preflight(runner, vphone_binary="vphone-cli")
    probe = {r.name: r for r in report.results}["vphone-cli"]
    assert probe.status == "fail"
    assert "amfidont" in probe.remediation.lower()


def test_csrutil_unresolvable_is_unknown_and_degraded(monkeypatch):
    # which() finds nothing anywhere: probes must degrade to unknown, never raise
    monkeypatch.setattr(shutil, "which", lambda name, path=None: None)
    runner = FakeRunner({**_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64")})
    report = run_preflight(runner, vphone_binary="vphone-cli")
    names = {r.name: r for r in report.results}
    assert names["sip"].status == "unknown"
    assert names["research-guests"].status == "unknown"
    assert names["sip"].remediation is not None
    assert "csrutil" in names["sip"].remediation
    assert names["research-guests"].remediation is not None
    assert "csrutil" in names["research-guests"].remediation
    assert report.verdict == "degraded"


_PGREP_AMFIDONT = ("/usr/bin/pgrep", "-fl", "amfidont --spoof-apple")


def _amfidont_env(stat: str):
    return {
        _PGREP_AMFIDONT: CommandResult(
            list(_PGREP_AMFIDONT), 0, "3346 python -m amfidont --spoof-apple", ""
        ),
        ("ps", "-o", "stat=", "-p", "3346"): CommandResult(["ps"], 0, stat, ""),
    }


def _fake_app(tmp_path):
    """A minimal vphone app bundle; the amfidont probe exec's the bundle
    binary itself (the macOS-platform _macos path amfidont serves)."""
    app = tmp_path / "vphone-cli.app"
    binary = app / "Contents/MacOS/vphone-cli"
    binary.parent.mkdir(parents=True)
    binary.write_text("")
    return binary, binary


def test_amfidont_suspended_state_fails():
    runner = FakeRunner(_amfidont_env(stat="T"))
    report = run_preflight(runner, vphone_binary="vphone-cli")
    amfi = {r.name: r for r in report.results}["amfidont"]
    assert amfi.status == "fail"
    assert "suspended" in amfi.remediation
    assert "amfidont_supervisor.sh" in amfi.remediation
    assert report.verdict == "blocked"


def test_amfidont_zombie_state_fails():
    amfi = {r.name: r for r in run_preflight(FakeRunner(_amfidont_env(stat="Z"))).results}[
        "amfidont"
    ]
    assert amfi.status == "fail" and "suspended/dead" in amfi.remediation


def test_amfidont_probe_ok_passes(tmp_path):
    binary, probe = _fake_app(tmp_path)
    runner = FakeRunner({**_amfidont_env(stat="Ss"), **_out([str(probe), "--help"], "")})
    amfi = {r.name: r for r in run_preflight(runner, vphone_binary=str(binary)).results}["amfidont"]
    assert amfi.status == "pass"
    assert "probe rc=0" in amfi.detail
    assert "vphone-cli probe" in amfi.detail


def test_amfidont_probe_killed_fails(tmp_path):
    binary, probe = _fake_app(tmp_path)
    runner = FakeRunner({**_amfidont_env(stat="Ss"), **_out([str(probe), "--help"], "", rc=137)})
    report = run_preflight(runner, vphone_binary=str(binary))
    amfi = {r.name: r for r in report.results}["amfidont"]
    assert amfi.status == "fail"
    assert "not delivering" in amfi.detail
    assert "amfidont_supervisor.sh" in amfi.remediation
    assert report.verdict == "blocked"


def test_amfidont_probe_timeout_is_fail_not_crash(tmp_path):
    """vphone-cli --help exits promptly; a hung probe means amfid is stopped
    mid-validation — a FAIL row naming the supervisor, never a crash (the
    naive version raised TimeoutError out of preflight)."""

    binary, probe = _fake_app(tmp_path)

    class TimeoutRunner(FakeRunner):
        def run(self, args, timeout=None):
            if tuple(args) == (str(probe), "--help"):
                raise TimeoutError(f"timed out after {timeout}s")
            return super().run(args, timeout)

    amfi = {
        r.name: r
        for r in run_preflight(
            TimeoutRunner(_amfidont_env(stat="Ss")), vphone_binary=str(binary)
        ).results
    }["amfidont"]
    assert amfi.status == "fail"
    assert "hung" in amfi.detail


def test_amfidont_row_ignores_supervisor_processes(tmp_path):

    class SupervisorOnlyRunner(FakeRunner):
        def run(self, args, timeout=None):
            if tuple(args) == _PGREP_AMFIDONT:
                return CommandResult(
                    list(args),
                    0,
                    "10961 sudo -b scripts/amfidont_supervisor.sh\n"
                    "10963 /bin/bash scripts/amfidont_supervisor.sh",
                    "",
                )
            return super().run(args, timeout)

    amfi = {
        r.name: r
        for r in run_preflight(SupervisorOnlyRunner({}), vphone_binary="vphone-cli").results
    }["amfidont"]
    assert amfi.status == "unknown"
    assert "not detected" in amfi.detail


def test_cross_pointer_links_suspended_daemon_and_rc9_launch():
    runner = FakeRunner(
        {
            **_amfidont_env(stat="T"),
            **_out(["vphone-cli", "--help"], "", rc=-9),
        }
    )
    results = {r.name: r for r in run_preflight(runner, vphone_binary="vphone-cli").results}
    assert "this is why vphone-cli launches die rc -9" in results["amfidont"].remediation
    assert "check the amfidont row" in results["vphone-cli"].remediation


# --- Carried-patch guard ---


def _patch_env(monkeypatch, tmp_path, content: bytes):
    """Point the resolver at a tmp rpcserver_ios with the given content."""
    from dokimos.host import preflight

    f = tmp_path / "rpcserver_ios"
    f.write_bytes(content)
    monkeypatch.setattr(preflight, "_carried_patch_path", lambda binary: f)


def test_carried_patch_known_good_hash_passes(monkeypatch, tmp_path):
    _patch_env(monkeypatch, tmp_path, b"carried-build")
    monkeypatch.setattr(
        preflight, "_CARRIED_RPCSERVER_SHA", hashlib.sha256(b"carried-build").hexdigest()
    )
    probe = preflight._probe_vphone_patch(FakeRunner({}), "vphone-cli")
    assert probe.status == "pass"
    assert probe.detail.startswith(f"sha256 {hashlib.sha256(b'carried-build').hexdigest()[:12]}")
    assert "1.0.12-era rpcserver_ios" in probe.detail


def test_carried_patch_known_broken_hash_fails_with_restore(monkeypatch, tmp_path):
    _patch_env(monkeypatch, tmp_path, b"broken-1.0.13-swap")
    monkeypatch.setattr(
        preflight, "_BROKEN_RPCSERVER_SHA", hashlib.sha256(b"broken-1.0.13-swap").hexdigest()
    )
    probe = preflight._probe_vphone_patch(FakeRunner({}), "vphone-cli")
    assert probe.status == "fail"
    assert probe.remediation is not None
    assert "restore" in probe.remediation
    assert "README.md" in probe.remediation


def test_carried_patch_unrecognized_hash_warns_names_upstream(monkeypatch, tmp_path):
    _patch_env(monkeypatch, tmp_path, b"some-future-upstream-build")
    probe = preflight._probe_vphone_patch(FakeRunner({}), "vphone-cli")
    assert probe.status == "warn"
    assert probe.remediation is not None
    assert "upstream" in probe.remediation
    assert "README.md" in probe.remediation


def test_carried_patch_unresolvable_is_unknown(monkeypatch):
    monkeypatch.setattr(preflight, "_carried_patch_path", lambda binary: None)
    probe = preflight._probe_vphone_patch(FakeRunner({}), "vphone-cli")
    assert probe.status == "unknown"
    assert probe.remediation is not None
    assert "README.md" in probe.remediation


def test_carried_patch_path_resolves_app_bundle_and_rejects_bare_bin(tmp_path):
    app = tmp_path / "vphone-cli.app"
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    rpc = app / "Contents" / "Resources" / "scripts" / "resources" / "cfw_dev" / "rpcserver_ios"
    rpc.parent.mkdir(parents=True)
    rpc.write_bytes(b"x")
    link = tmp_path / "local" / "bin" / "vphone-cli"
    link.parent.mkdir(parents=True)
    link.symlink_to(macos / "vphone-cli")
    assert preflight._carried_patch_path(str(link)) == rpc.resolve()
    bare = tmp_path / "usr" / "local" / "bin" / "foo"
    assert preflight._carried_patch_path(str(bare)) is None


def test_probe_arch_reads_indented_model_name():
    """system_profiler indents its fields; flat-fixture tests hid the miss."""
    runner = FakeRunner(
        {
            **_out(["/usr/sbin/sysctl", "-n", "hw.machine"], "arm64"),
            **_out(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], ""),
            **_out(
                ["/usr/sbin/system_profiler", "SPHardwareDataType"],
                "Hardware:\n\n    Model Name: MacBook Pro\n    Chip: Apple M3 Pro\n",
            ),
        }
    )
    report = run_preflight(runner, vphone_binary="vphone-cli")
    arch = {r.name: r for r in report.results}["arch"]
    assert arch.status == "pass"
    assert "MacBook Pro" in arch.detail


def test_local_network_warns_when_non_root_and_no_exemption():
    runner = FakeRunner(
        {
            **_out(["/usr/bin/id", "-u"], "501"),
            **_out(
                ["/usr/bin/defaults", "read", "com.apple.network.local-network"],
                "",
                rc=1,
            ),
        }
    )
    res = {r.name: r for r in run_preflight(runner).results}["local-network"]
    assert res.status == "warn"
    assert "EHOSTUNREACH" in res.detail
    assert "AllowedEthernetLocalNetworkAddresses" in (res.remediation or "")


def test_local_network_passes_as_root():
    runner = FakeRunner({**_out(["/usr/bin/id", "-u"], "0")})
    res = {r.name: r for r in run_preflight(runner).results}["local-network"]
    assert res.status == "pass"


def test_guest_transport_reports_relay_availability():
    # macOS ships /usr/bin/ssh + /usr/bin/nc and the repo ships askpass.sh.
    res = {r.name: r for r in run_preflight(FakeRunner({})).results}["guest-transport"]
    assert res.status == "pass"
    assert "relay" in res.detail


def test_local_network_passes_with_subnet_exemption():
    runner = FakeRunner(
        {
            **_out(["/usr/bin/id", "-u"], "501"),
            **_out(
                ["/usr/bin/defaults", "read", "com.apple.network.local-network"],
                'AllowedEthernetLocalNetworkAddresses = ( "192.168.64.0/24" )',
            ),
        }
    )
    res = {r.name: r for r in run_preflight(runner).results}["local-network"]
    assert res.status == "pass"
