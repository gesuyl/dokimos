from dokimos.env.vphone2.cli import LaunchpadStatus
from dokimos.host.preflight import _probe_boot_args, _probe_launchpad
from dokimos.host.runner import CommandResult


def _status(**overrides) -> LaunchpadStatus:
    base = dict(
        host_ready=True,
        helper="ready (22)",
        default_bundle="2.19.0",
        active_bundle="2.19.0",
        bundle_ready=True,
        can_install_bundles=True,
        machines=1,
        running=0,
        libraries=(),
        developer_tools=True,
    )
    base.update(overrides)
    return LaunchpadStatus(**base)


class _Runner:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def run(self, args, timeout=None):
        return CommandResult(list(args), 0, self.stdout, "")


def test_launchpad_pass_detail_leaves_the_bundle_to_the_pin_check():
    out = _probe_launchpad(_status(), None)
    assert out.status == "pass"
    assert out.detail == "host ready; helper ready (22)"  # no duplicate bundle version


def test_launchpad_unavailable_remediation_points_at_vm_setup():
    out = _probe_launchpad(None, FileNotFoundError("vphone-launchpad-cli"))
    assert out.status == "fail"
    assert "vm setup" in (out.remediation or "")


def test_boot_args_empty_reads_as_none():
    out = _probe_boot_args(_Runner(""))
    assert out.status == "pass" and out.detail == "(none)"


def test_boot_args_reports_and_warns_on_the_amfi_boot_arg():
    out = _probe_boot_args(_Runner("amfi_get_out_of_my_way=1 -v"))
    assert out.status == "warn"
    assert "amfi_get_out_of_my_way" in out.detail
