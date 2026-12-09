"""Golden-VM lifecycle: verify, optionally export, clone per assessment, and clean."""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Callable
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory

from dokimos.config import DokimosConfig, SshConfig
from dokimos.env.golden import GoldenReport, verify_golden
from dokimos.env.guest import GuestLocator
from dokimos.env.provisioning import (
    ProvisioningError,
    stage_extra_debs,
    supervisor_deb_paths,
    verify_guest_tools,
)
from dokimos.env.ssh import SshClient, wait_ssh_ready
from dokimos.env.vphone_cli import VmReport, VphoneCLI
from dokimos.host.runner import CommandRunner, LocalCommandRunner

# Injection seams. They default to None (not to the imported callables) so the
# module-global names below are resolved at CALL time — that is what lets tests
# monkeypatch `lifecycle.wait_ssh_ready` / `lifecycle.GuestLocator` /
# `lifecycle.stage_extra_debs` / `lifecycle.verify_guest_tools` land.
SshWait = Callable[[str, SshConfig], SshClient]
LocatorFactory = Callable[[VphoneCLI, Path], GuestLocator]

# First-boot provisioning race bound (verify-tools-races-jb-setup): the deb
# batch completes ~60-90s after SSH ready on the post-create boot.
_JB_SETUP_WAIT = 90.0
_JB_SETUP_POLL = 15.0


def ensure_golden(
    vphone: VphoneCLI,
    config: DokimosConfig,
    *,
    export: bool = False,
    ssh_wait: SshWait | None = None,
    locator_factory: LocatorFactory | None = None,
) -> VmReport:
    stage_extra_debs(config, local=supervisor_deb_paths(), require_local=True)
    assert config.vphone_root is not None
    if not vphone.vm_exists(config.golden_name):
        # Foreground + interactive on purpose: vm create needs the sudo password
        # for the CFW host-mount step. Debs staged above install on first boot.
        print(
            f"golden: creating VM {config.golden_name} (interactive sudo for the CFW host-mount)",
            flush=True,
        )
        vphone.vm_create(config.golden_name, variant=config.variant, frida=config.frida)
    else:
        print(f"golden: VM {config.golden_name} exists", flush=True)

    log_path = config.vphone_root / "logs" / f"{config.golden_name}-ensure.log"
    print(f"golden: launching headless (log: {log_path})", flush=True)
    vphone.vm_launch(config.golden_name, headless=True, log_path=log_path)
    locator = (locator_factory or GuestLocator)(vphone, config.vphone_root / "VMs")
    print("golden: waiting for guest IP (up to 300s)", flush=True)
    ip = locator.resolve(config.golden_name, log_path, timeout=300)
    ssh: SshClient = (ssh_wait or wait_ssh_ready)(ip, config.ssh)
    # Context manager so the connection closes on EVERY path — including the
    # ProvisioningError raise below (raise used to precede the close).
    with ssh:
        print("golden: verifying guest tools", flush=True)
        missing = [tool for tool, ok in verify_guest_tools(ssh).items() if not ok]
        if missing:
            # First-boot provisioning races verify (verify-tools-races-jb-setup):
            # the create flow's injected shutdown interrupts the deb batch; it
            # completes on THIS boot ~60-90s after SSH ready. Wait for the
            # guest's completion marker, re-checking; marker-present + still
            # missing ⇒ the original rebuild diagnosis stands.
            started = dt.datetime.now()
            deadline = started + dt.timedelta(seconds=_JB_SETUP_WAIT)
            while dt.datetime.now() < deadline:
                rc, _, _ = ssh.run(
                    'grep -q "vphone_jb_setup.sh complete" /var/log/vphone_jb_setup.log',
                    timeout=15.0,
                )
                if rc == 0:
                    waited = (dt.datetime.now() - started).total_seconds()
                    missing = [tool for tool, ok in verify_guest_tools(ssh).items() if not ok]
                    if not missing:
                        break
                    break  # marker seen, tools still missing — no more waiting
                time.sleep(_JB_SETUP_POLL)
            if missing:
                raise ProvisioningError(
                    f"golden VM missing tools: {', '.join(missing)}",
                    diagnosis=(
                        "The debs in dokimos/provisioning/debs.list install on the golden "
                        "VM's FIRST boot only. Debs were staged after creation — rebuild: "
                        "`dokimos env clean --include-golden && dokimos env ensure`. "
                        f"(waited {waited:.0f}s for vphone_jb_setup completion)"
                    ),
                )

        print("golden: verifying the supervisor contract", flush=True)
        golden = verify_golden(ssh)
        if not golden.ok:
            raise ProvisioningError(
                "golden contract failed: " + "; ".join(golden.problems),
                diagnosis=(
                    "The golden does not match the current tool. Build the supervisor "
                    "package and rebuild: `./guest/build.sh && dokimos env clean "
                    "--include-golden && dokimos env ensure`."
                ),
            )

    print(f"golden: stopping {config.golden_name}", flush=True)
    vphone.vm_stop(config.golden_name)
    if export:
        archive = config.vphone_root / "exports" / f"{config.golden_name}.tzst"
        print(f"golden: exporting → {archive}", flush=True)
        archive.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=archive.parent) as staging_dir:
            staged_archive = Path(staging_dir) / archive.name
            vphone.vm_export(config.golden_name, staged_archive)
            staged_archive.replace(archive)
    return vphone.vm_info(config.golden_name)


def launch_and_verify_golden(
    vphone: VphoneCLI,
    config: DokimosConfig,
    *,
    ssh_wait: SshWait | None = None,
    locator_factory: LocatorFactory | None = None,
) -> GoldenReport:
    """Launch the golden, check its supervisor contract, stop it."""
    root = config.vphone_root or Path.home() / ".vphone"
    if not vphone.vm_exists(config.golden_name):
        raise ProvisioningError(
            f"golden VM missing: {config.golden_name}",
            diagnosis="Run `dokimos env ensure` first — it builds the golden VM.",
        )
    log_path = root / "logs" / f"{config.golden_name}-verify.log"
    print(f"golden: launching headless to verify (log: {log_path})", flush=True)
    vphone.vm_launch(config.golden_name, headless=True, log_path=log_path)
    locator = (locator_factory or GuestLocator)(vphone, root / "VMs")
    ip = locator.resolve(config.golden_name, log_path, timeout=300)
    ssh = (ssh_wait or wait_ssh_ready)(ip, config.ssh)
    with ssh:
        report = verify_golden(ssh)
    vphone.vm_stop(config.golden_name)
    return report


def app_template_path(config: DokimosConfig, ipa_path: Path) -> Path:
    with ipa_path.open("rb") as ipa:
        digest = file_digest(ipa, "sha256").hexdigest()
    root = config.vphone_root or Path.home() / ".vphone"
    return root / "VMs" / f"app-template-{digest}"


def app_template_ready(path: Path) -> bool:
    return (
        not path.is_symlink()
        and (path / "Disk.img").is_file()
        and (path / "config.plist").is_file()
        and not vm_image_held(path)
    )


def clone_for_assessment(
    vphone: VphoneCLI,
    config: DokimosConfig,
    app_label: str,
    *,
    run_logs: Path,
    ssh_wait: SshWait | None = None,
    locator_factory: LocatorFactory | None = None,
    copy_runner: CommandRunner | None = None,
) -> tuple[str, str]:
    """Boot an APFS copy of a stopped VM bundle. Clones share the template’s device identity."""
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"assess-{app_label}-{stamp}"
    root = config.vphone_root if config.vphone_root is not None else Path.home() / ".vphone"
    golden = root / "VMs" / config.golden_name
    if not golden.is_dir():
        raise ProvisioningError(
            f"golden VM missing: {golden}",
            diagnosis="Run `dokimos env ensure` first — it builds the golden VM "
            "assessments are cloned from.",
        )
    if _vm_is_running(golden):
        raise ProvisioningError(
            f"golden VM is running: {golden}",
            diagnosis="A running VM cannot be clonefile-copied consistently — stop it "
            "first (`vphone-cli vm stop " + config.golden_name + "`). "
            "`dokimos env ensure` leaves it stopped.",
        )
    runner = copy_runner if copy_runner is not None else LocalCommandRunner()
    foreign = foreign_running_vms(root, config.golden_name, runner)
    if foreign:
        raise ProvisioningError(
            f"refusing to clone while other VMs are running: {', '.join(foreign)}",
            diagnosis=(
                "Concurrent "
                "windowed VMs can wedge the guests' control agents. "
                "Stop them or run "
                "`dokimos env clean`, then retry."
            ),
            running_vms=foreign,
        )
    target = root / "VMs" / name
    res = runner.run(["cp", "-cR", str(golden), str(target)], timeout=600)
    if res.returncode != 0:
        raise ProvisioningError(
            f"APFS clonefile copy {golden} → {target} failed",
            diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
        )
    log_path = run_logs / "vm-launch.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # Use a windowed VM so the control socket can deliver input and screenshots.
    vphone.vm_launch(name, headless=False, log_path=log_path)
    locator = (locator_factory or GuestLocator)(vphone, root / "VMs")
    ip = locator.resolve(name, log_path, timeout=300)
    (ssh_wait or wait_ssh_ready)(ip, config.ssh).close()
    return name, ip


def clean_assessments(
    vphone: VphoneCLI,
    *,
    include_golden: bool = False,
    golden_name: str = "dokimos-golden",
    dry_run: bool = False,
) -> list[str]:
    selected: list[str] = []
    for vm in vphone.vm_list():
        if vm.name.startswith("assess-") or (include_golden and vm.name == golden_name):
            if not dry_run:
                vphone.vm_stop(vm.name)
                vphone.vm_delete(vm.name)
            selected.append(vm.name)
    return selected


def _vm_is_running(vm_dir: Path) -> bool:
    """A stale vphone.sock file survives windowed stops (headless launches
    never create one) — existence proves nothing. A live VM's socket answers;
    anything else means not running."""
    from dokimos.env.socket import SocketError, VphoneSocket

    sock = vm_dir / "vphone.sock"
    if not sock.exists():
        return False
    try:
        VphoneSocket(sock).call({"t": "screenshot", "screen": False})
        return True
    except (SocketError, OSError):
        return False


def vm_image_held(vm_dir: Path, runner: CommandRunner | None = None) -> bool:
    """The running oracle vphone-cli's own `vm stop` uses: some process holds
    the bundle's Disk.img. Unlike the sock probe this also flags a booted VM
    whose guest agent (vphone.sock) is dead — exactly the stale state the
    solo-VM guard exists to catch."""
    disk = vm_dir / "Disk.img"
    if not disk.exists():
        return False
    res = (runner or LocalCommandRunner()).run(
        ["/usr/sbin/lsof", "-t", "--", str(disk)], timeout=15
    )
    return res.returncode == 0 and bool(res.stdout.strip())


def foreign_running_vms(
    vphone_root: Path, golden_name: str, runner: CommandRunner | None = None
) -> list[str]:
    """Names of RUNNING non-golden VM bundles under `<vphone_root>/VMs`."""
    vms_dir = vphone_root / "VMs"
    if not vms_dir.is_dir():
        return []
    return [
        d.name
        for d in sorted(vms_dir.iterdir())
        if d.is_dir() and d.name != golden_name and vm_image_held(d, runner)
    ]
