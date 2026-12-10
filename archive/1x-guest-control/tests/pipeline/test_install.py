import base64
import json
import plistlib
import sqlite3
import zipfile
from contextlib import nullcontext
from dataclasses import replace as dc_replace
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from dokimos.config import DokimosConfig, mitm_confdir
from dokimos.env.socket import SocketError
from dokimos.evidence.retention import apply_plan, select_prunable
from dokimos.evidence.store import RunDir, RunStoreBusy
from dokimos.intake.provenance import Provenance
from dokimos.net.ca import ca_fingerprint
from dokimos.net.guest_proxy import CANARY_HOST
from dokimos.net.process import AdoptedMitm
from dokimos.pipeline import install as install_pipeline
from dokimos.pipeline.install import InstallAborted, InstallDeps, run_install

TRUST_JSON_KEYS = {
    "cli_trust",
    "cli_verified",
    "system_profile",
    "canary",
    "ca_fingerprint",
    "profile_state",
    "gui_probe",
    "errors",
}


def make_dev_ipa(tmp_path: Path) -> Path:
    ipa = tmp_path / "Demo.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist",
            plistlib.dumps(
                {"CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": "DemoApp"}
            ),
        )
        zf.writestr("Payload/Demo.app/DemoApp", b"\xcf\xfa\xed\xfe" + b"\x00" * 28)
    return ipa


FAKE_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    + base64.encodebytes(b"\x30\x82\x01fake-der-bytes").decode()
    + "-----END CERTIFICATE-----\n"
)


def hermetic_config(tmp_path: Path) -> DokimosConfig:
    """Config whose mitm confdir (and CA) live under tmp_path — network prep
    (prepare_guest_network) must never touch the real ~/.dokimos/mitm from a
    test, exactly as adoption would not on an adopt-only machine."""
    confdir = tmp_path / "mitm-confdir"
    confdir.mkdir(exist_ok=True)
    (confdir / "mitmproxy-ca-cert.pem").write_text(FAKE_CA_PEM)
    return dc_replace(DokimosConfig(), proxy=dc_replace(DokimosConfig().proxy, confdir=confdir))


def build_deps(tmp_path, *, provenance=None, install_ok=True, traffic=True) -> InstallDeps:
    canary_flows: list[dict[str, str]] = []

    class FakeSsh:
        def __init__(self):
            self.closed = False

        def run(self, cmd, timeout=None):
            if cmd.startswith("curl"):
                for arg in cmd.split():
                    if traffic and arg.startswith(f"http://{CANARY_HOST}/"):
                        canary_flows.append({"host": CANARY_HOST, "path": urlsplit(arg).path})
                return 0, "200\n", ""  # trust verify + canary curls succeed
            return 0, "", ""

        def get_file(self, remote, local, timeout=None):
            if remote.endswith("preferences.plist"):
                # network prep round-trips preferences.plist through us
                local.write_bytes(plistlib.dumps({"NetworkServices": {}}))
            elif remote.endswith("keychain-2.db"):
                # read_profile_state pulls the guest keychain host-side
                con = sqlite3.connect(local)
                try:
                    con.execute(
                        "CREATE TABLE cert (ctyp INTEGER, cenc INTEGER, persistref BLOB, sha1 BLOB)"
                    )
                    con.execute("INSERT INTO cert VALUES (3, 3, x'00', x'ab')")
                    con.commit()
                finally:
                    con.close()
            else:
                raise AssertionError(f"unexpected pull: {remote}")

        def put_file(self, local, remote):
            pass

        def close(self):
            self.closed = True

    class FakeVphone:
        def version(self):
            return "1.0.0"

        def vm_info(self, name):
            from dokimos.env.vphone_cli import VmReport

            return VmReport(
                name=name, ios_version="26.1", ios_build="23B74", variant="jb", udid="UDID-1"
            )

    class FakeCtl:
        def health(self):
            return {"status": "ok", "mocks": []}

        def capture(self, label):
            start = len(canary_flows)
            return nullcontext(SimpleNamespace(flows=lambda: canary_flows[start:]))

        def flows(self, host=None, limit=200):
            return [{"host": "example.com", "scheme": "https", "status": 200}]

    return InstallDeps(
        vphone=FakeVphone(),
        clone=lambda vphone, config, label, run_logs: ("assess-demo-1", "192.168.64.23"),
        resolve_guest=lambda vm_name, run_logs: "192.168.64.23",
        ssh_wait=lambda ip, cfg, timeout=180: FakeSsh(),
        nat_addr=lambda ip: "192.168.64.1",
        inspect=lambda path: provenance or Provenance("dev", 0, "com.example.demo", None, ""),
        install=lambda route, ssh, ipa, bundle, nat, sock=None, *, reused_vm=False: (
            {"ok": install_ok, "route": route, "detail": "", "container": None}
            if isinstance(route, str)
            else None
        ),
        ensure_mitm=lambda *a, **k: (AdoptedMitm(pid=2718), "adopted"),
        controller=lambda: FakeCtl(),
    )


def test_install_holds_run_store_activity_during_writes(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.setattr("dokimos.evidence.store.runs_root", lambda: tmp_path / "runs")
    deps = build_deps(tmp_path)
    install = deps.install

    def install_while_pruning(*args, **kwargs):
        plan = select_prunable(tmp_path / "runs", keep=0)
        assert len(plan.to_delete) == 1
        with pytest.raises(RunStoreBusy):
            apply_plan(plan, dry_run=False)
        return install(*args, **kwargs)

    deps.install = install_while_pruning
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps)
    plan = select_prunable(tmp_path / "runs", keep=0)
    assert apply_plan(plan, dry_run=False) == [outcome.run_dir]


def test_happy_path_writes_manifest_and_evidence(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = build_deps(tmp_path)
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps)
    assert outcome.traffic_verified is True
    manifest = Path(outcome.manifest_path).read_text()
    assert '"ios_version": "26.1"' in manifest
    assert '"traffic_verified": true' in manifest
    assert Path(outcome.run_dir, "logs").is_dir()
    screenshot_error = Path(outcome.run_dir, "evidence/screenshots/after-install.ERROR.txt")
    assert "VM root" in screenshot_error.read_text()


@pytest.mark.parametrize("vm_name", [None, "assess-reused"])
def test_passes_vm_reuse_to_install_route(tmp_path, monkeypatch, vm_name):
    from unittest.mock import Mock

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    base = build_deps(tmp_path)
    install = Mock(wraps=base.install)
    deps = dc_replace(base, install=install)

    run_install(ipa, hermetic_config(tmp_path), deps=deps, vm_name=vm_name)

    assert install.call_args.kwargs["reused_vm"] is (vm_name is not None)


@pytest.mark.parametrize("fails", [False, True])
def test_install_screenshot_attempts_once(tmp_path, monkeypatch, fails):
    requests = []
    sleeps = []

    class FakeSocket:
        def __init__(self, path, timeout=30.0):
            assert path == tmp_path / "VMs" / "assess-demo-1" / "vphone.sock"
            self.timeout = timeout

        def screenshot(self, path):
            requests.append(self.timeout)
            if fails:
                raise SocketError("screenshot failed", diagnosis="encodingFailed")
            Path(path).write_bytes(b"fixture image")

    monkeypatch.setattr(install_pipeline, "VphoneSocket", FakeSocket)
    monkeypatch.setattr(install_pipeline.time, "sleep", sleeps.append)
    run = RunDir(tmp_path / "run")
    install_pipeline._screenshot_evidence("assess-demo-1", DokimosConfig(vphone_root=tmp_path), run)
    assert requests == [2.0]
    assert sleeps == []
    screenshots = run.evidence / "screenshots"
    if fails:
        assert "encodingFailed" in (screenshots / "after-install.ERROR.txt").read_text()
        assert not (screenshots / "after-install.png").exists()
    else:
        assert (screenshots / "after-install.png").read_bytes() == b"fixture image"
        assert not (screenshots / "after-install.ERROR.txt").exists()


def test_appstore_ipa_aborts_with_diagnosis_and_keeps_evidence(tmp_path, monkeypatch):
    ipa = tmp_path / "Store.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/S.app/Info.plist",
            plistlib.dumps({"CFBundleIdentifier": "com.example.store", "CFBundleExecutable": "S"}),
        )
    monkeypatch.chdir(tmp_path)
    appstore = Provenance("appstore", 1, "com.example.store", None, "FairPlay-encrypted executable")
    deps = build_deps(tmp_path, provenance=appstore)
    with pytest.raises(Exception) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "FairPlay-encrypted" in exc.value.diagnosis
    runs = list((tmp_path / "runs").iterdir())
    assert runs, "evidence dir must exist even on abort"


def test_canary_failure_aborts_with_diagnosis(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = build_deps(tmp_path, traffic=False)
    with pytest.raises(Exception) as exc:
        run_install(ipa, hermetic_config(tmp_path), deps=deps)
    assert (
        "proxy" in getattr(exc.value, "diagnosis", "").lower()
        or "traffic" in str(exc.value).lower()
    )


def test_ssh_wait_failure_aborts_with_manifest_and_diagnosis(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    from dokimos.env.ssh import SshError

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    def refused(ip, cfg, timeout=180):
        raise SshError("SSH connect failed", diagnosis="refused")

    deps = dc_replace(build_deps(tmp_path), ssh_wait=refused)
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "refused" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written on the ssh abort path"


def test_nat_addr_failure_aborts_with_manifest_and_diagnosis(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    from dokimos.env.guest import GuestError

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    def no_route(ip):
        raise GuestError("no interface route", diagnosis="route get empty")

    deps = dc_replace(build_deps(tmp_path), nat_addr=no_route)
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "route get empty" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written on the NAT-discovery abort path"


def test_mitm_start_failure_aborts_with_manifest(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    def no_mitmdump(log_path, listen_port, control_port, confdir):
        raise FileNotFoundError("mitmdump")

    deps = dc_replace(build_deps(tmp_path), ensure_mitm=no_mitmdump)
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "mitmdump" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written when mitmdump is missing"


def test_canary_exception_aborts_with_manifest_and_diagnosis(tmp_path, monkeypatch):
    """The canary ssh call dying still aborts the install (binding contract):
    prepare_guest_network DEGRADES and records the failure in the outcome, and
    run_install aborts on the canary leg — checked from the outcome, not an
    inline raise. The seam lives in dokimos.net.guest_proxy now."""
    import dokimos.net.guest_proxy as guest_proxy_mod
    from dokimos.env.ssh import SshError

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    def dead_guest_ssh(ssh, controller, *, proxy_host, proxy_port, timeout=30.0):
        raise SshError("cmd failed", diagnosis="guest ssh died")

    monkeypatch.setattr(guest_proxy_mod, "verify_traffic_canary", dead_guest_ssh)
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, hermetic_config(tmp_path), deps=build_deps(tmp_path))
    assert "guest ssh died" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written when the canary ssh call dies"
    # the degraded outcome is evidence even on the abort path
    trust = json.loads(
        list((tmp_path / "runs").glob("*/evidence/network/trust.json"))[0].read_text()
    )
    assert trust["canary"] is False
    assert "guest ssh died" in trust["errors"]["canary"]


def test_proxy_injection_failure_aborts_even_when_canary_passes(tmp_path, monkeypatch):
    import dokimos.net.guest_proxy as guest_proxy_mod

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    def broken_proxy(ssh, proxy_host, proxy_port):
        raise RuntimeError("configd restart failed: no respawns")

    monkeypatch.setattr(guest_proxy_mod, "configure_guest_proxy", broken_proxy)
    deps = build_deps(tmp_path, traffic=True)  # canary leg OK — must NOT save the run
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, hermetic_config(tmp_path), deps=deps)
    assert "guest proxy config failed" in str(exc.value)
    assert "configd restart failed" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written on the proxy abort path"
    # the degraded outcome (proxy error + passing canary) is evidence too
    trust = json.loads(
        list((tmp_path / "runs").glob("*/evidence/network/trust.json"))[0].read_text()
    )
    assert trust["errors"]["proxy"].startswith("RuntimeError: configd restart failed")
    assert trust["canary"] is True, "the fixture: canary passes, injection does not"


def test_network_prep_writes_trust_json_into_the_run_dir(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    config = hermetic_config(tmp_path)
    outcome = run_install(ipa, config, deps=build_deps(tmp_path))

    trust = json.loads(Path(outcome.run_dir, "evidence", "network", "trust.json").read_text())
    assert set(trust) == TRUST_JSON_KEYS
    assert trust["canary"] is True
    assert trust["cli_trust"] is True and trust["cli_verified"] is True
    assert trust["ca_fingerprint"] == ca_fingerprint(mitm_confdir(config) / "mitmproxy-ca-cert.pem")
    assert trust["profile_state"]["profile"] == "yes"
    assert trust["gui_probe"] is None
    assert trust["errors"] is None
    assert "profile installed: yes" in trust["system_profile"]


def test_canary_abort_still_writes_the_degraded_trust_outcome(tmp_path, monkeypatch):
    """Degrade-not-abort INSIDE prep, abort-at-caller: a canary that never
    appears aborts the install, and the outcome explaining it survives."""
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = build_deps(tmp_path, traffic=False)
    with pytest.raises(InstallAborted):
        run_install(ipa, hermetic_config(tmp_path), deps=deps)
    trust_files = list((tmp_path / "runs").glob("*/evidence/network/trust.json"))
    assert trust_files, "the degraded outcome must be written even on the abort path"
    trust = json.loads(trust_files[0].read_text())
    assert trust["canary"] is False
    assert set(trust) == TRUST_JSON_KEYS


def test_vphone_version_failure_aborts_with_manifest_and_diagnosis(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    from dokimos.env.vphone_cli import VphoneError

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)

    class DeadVphone:
        def version(self):
            raise VphoneError("vphone-cli --version exited 1", diagnosis="binary not launchable")

    deps = dc_replace(build_deps(tmp_path), vphone=DeadVphone())
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "not launchable" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written when vphone-cli --version fails"


def test_install_exception_aborts_and_closes_ssh(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    seen = {}

    def boom(route, ssh, ipa, bundle, nat, sock=None, *, reused_vm=False):
        seen["ssh"] = ssh
        raise RuntimeError("trollstore exploded")

    deps = dc_replace(build_deps(tmp_path), install=boom)
    with pytest.raises(InstallAborted) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "trollstore exploded" in exc.value.diagnosis
    assert seen["ssh"].closed is True, "ssh must be closed on the install abort path"
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "partial manifest must be written on the install abort path"


def _unsigned_provenance():
    return Provenance(
        "unsigned",
        0,
        "com.dokimos.fixture",
        None,
        "No provisioning profile and not FairPlay-encrypted — install with "
        "`dokimos install --allow-unsigned`.",
    )


def test_unsigned_rejected_without_flag(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = build_deps(tmp_path, provenance=_unsigned_provenance())
    with pytest.raises(Exception) as exc:
        run_install(ipa, DokimosConfig(), deps=deps)
    assert "allow-unsigned" in str(exc.value) or "allow-unsigned" in getattr(
        exc.value, "diagnosis", ""
    )


def test_unsigned_allowed_with_flag_records_manifest(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = build_deps(tmp_path, provenance=_unsigned_provenance())
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps, allow_unsigned=True)
    assert outcome.traffic_verified is True
    manifest = Path(outcome.manifest_path).read_text()
    assert '"provenance_kind": "unsigned"' in manifest
    assert '"unsigned_allowed": true' in manifest


def test_fairplay_still_rejected_even_with_flag(tmp_path, monkeypatch):
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    fairplay = Provenance("appstore", 1, "com.example.store", None, "FairPlay-encrypted executable")
    from dokimos.pipeline.install import InstallAborted

    deps = build_deps(tmp_path, provenance=fairplay)
    with pytest.raises(InstallAborted):
        run_install(ipa, DokimosConfig(), deps=deps, allow_unsigned=True)


def test_healthy_mitm_is_reused_not_respawned(tmp_path, monkeypatch):
    from dataclasses import replace as dc_replace

    from dokimos.net import process as proc_mod
    from dokimos.net.process import ensure_mitm, local_identity

    class HealthySameAddon:
        def health(self):
            return {"status": "ok", "mocks": [], "identity": local_identity()}

        def flows(self, host=None, limit=200):
            return []

    started = []
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: HealthySameAddon())
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: started.append(1) or None)
    # The adopted branch resolves the live pid via pgrep/ps — fake the seams
    # so the test stays hermetic (no real process table scan).
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [])
    deps = dc_replace(build_deps(tmp_path), ensure_mitm=ensure_mitm)
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps)
    assert outcome.traffic_verified is True
    assert started == []  # never spawned: control API was already healthy


def test_manifest_records_mitm_mode_and_pid(tmp_path, monkeypatch):
    import json
    from dataclasses import replace as dc_replace

    class Spawned:
        pid = 4242

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    deps = dc_replace(
        build_deps(tmp_path), ensure_mitm=lambda *a, **k: (Spawned(), "respawned-stale")
    )
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps)
    manifest = json.loads(Path(outcome.manifest_path).read_text())
    assert manifest["mitm_mode"] == "respawned-stale"
    assert manifest["mitm_pid"] == 4242


def test_adopted_mitm_records_live_pid_in_manifest(tmp_path, monkeypatch):
    import json
    from dataclasses import replace as dc_replace

    from dokimos.net import process as proc_mod
    from dokimos.net.process import ensure_mitm, local_identity

    class HealthySameAddon:
        # Same zombie guard as the reuse test above: adoption probes /flows.
        def health(self):
            return {"status": "ok", "mocks": [], "identity": local_identity()}

        def flows(self, host=None, limit=200):
            return []

    started = []
    monkeypatch.setattr(proc_mod, "_controller_for", lambda port: HealthySameAddon())
    monkeypatch.setattr(proc_mod, "start_mitm", lambda *a, **k: started.append(1) or None)
    monkeypatch.setattr(proc_mod, "_pgrep_stale", lambda: [111, 222])

    def fake_ps(pid, field):
        comm_and_argv = {
            111: ("grep", "grep mitmdump dokimos/net/addon_script.py"),
            222: (
                "/wt/.venv/bin/python",
                "/wt/.venv/bin/python /wt/.venv/bin/mitmdump -s "
                "/wt/dokimos/net/addon_script.py --listen-port 8080",
            ),
        }.get(pid)
        if comm_and_argv is None:
            return ""
        return comm_and_argv[0] if field == "comm=" else comm_and_argv[1]

    monkeypatch.setattr(proc_mod, "_ps", fake_ps)
    deps = dc_replace(build_deps(tmp_path), ensure_mitm=ensure_mitm)
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps)
    manifest = json.loads(Path(outcome.manifest_path).read_text())
    assert manifest["mitm_mode"] == "adopted"
    assert manifest["mitm_pid"] == 222
    assert started == []  # adopted, never spawned


def test_mitm_version_comes_from_subprocess_not_log():
    """The mitmdump log's first line can be an error banner on port-rebind;
    the version must come from `mitmdump --version` (deterministic)."""
    from dokimos.pipeline.install import _mitm_version

    version = _mitm_version()
    assert version is not None
    assert "mitmproxy" in version.lower() or version[0].isdigit()


def test_reused_vm_resolves_guest_ip_not_placeholder(tmp_path, monkeypatch):
    """,--vm must locate the RUNNING guest's current address (DHCP leases
    move between boots); the branch previously handed ssh_wait the literal
    placeholder "unknown-reused-vm" and could never connect."""
    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    seen: list[str] = []
    base = build_deps(tmp_path)

    def recording_ssh_wait(ip, cfg, timeout=180):
        seen.append(ip)
        return base.ssh_wait(ip, cfg, timeout=timeout)

    deps = InstallDeps(
        **{
            **vars(base),
            "ssh_wait": recording_ssh_wait,
            "resolve_guest": lambda vm, logs: "192.168.64.83",
        }
    )
    outcome = run_install(ipa, hermetic_config(tmp_path), deps=deps, vm_name="assess-reuse-1")
    assert seen == ["192.168.64.83"], f"ssh_wait got {seen}"
    assert outcome.guest_ip == "192.168.64.83"


@pytest.mark.parametrize(
    ("opt_in", "changed", "listing", "from_template", "expected_route"),
    [
        (True, False, "exact", True, "template"),
        (True, True, "exact", False, "auto"),
        (True, False, "similar", True, "auto"),
        (True, False, "missing", True, "auto"),
        (True, False, "failed", True, "auto"),
        (True, False, "unreachable", True, "auto"),
        (False, False, "exact", False, "auto"),
    ],
)
def test_app_template_install_route(
    tmp_path, monkeypatch, opt_in, changed, listing, from_template, expected_route
):
    from hashlib import sha256
    from unittest.mock import Mock

    import dokimos.env.lifecycle as lifecycle

    ipa = make_dev_ipa(tmp_path)
    monkeypatch.chdir(tmp_path)
    cfg = dc_replace(hermetic_config(tmp_path), vphone_root=tmp_path)
    key = sha256(ipa.read_bytes()).hexdigest()
    template = tmp_path / "VMs" / f"app-template-{key}"
    template.mkdir(parents=True)
    (template / "Disk.img").touch()
    (template / "config.plist").touch()
    monkeypatch.setattr(lifecycle, "vm_image_held", lambda _: False)
    if changed:
        with zipfile.ZipFile(ipa, "a") as archive:
            archive.comment = b"changed IPA with the same bundle ID"

    base = build_deps(tmp_path)
    clone = Mock(wraps=base.clone)
    install = Mock(wraps=base.install)
    ssh = base.ssh_wait(None, None)
    previous_run = ssh.run
    registry_probes = []

    def guest_run(cmd, timeout=None):
        if "uicache -l" not in cmd:
            return previous_run(cmd, timeout)
        registry_probes.append((cmd, timeout))
        if listing == "unreachable":
            raise TimeoutError("probe did not answer")
        rows = {
            "exact": "com.example.demo : /path/Demo.app\n",
            "similar": "com.example.demo.other : /path/Demo.app\n",
        }
        return int(listing == "failed"), rows.get(listing, ""), ""

    ssh.run = guest_run
    deps = dc_replace(base, clone=clone, install=install, ssh_wait=lambda *a: ssh)
    outcome = run_install(ipa, cfg, reuse_template=opt_in, deps=deps)

    source = clone.call_args.args[1].golden_name
    assert source == (template.name if from_template else cfg.golden_name)
    assert bool(registry_probes) is from_template
    assert install.call_count == int(expected_route != "template")
    assert outcome.traffic_verified
    manifest = json.loads(outcome.manifest_path.read_text())
    assert manifest["install_route"] == expected_route
    assert manifest["traffic_verified"] is True


@pytest.mark.parametrize("stop_failed", [False, True])
def test_prepare_app_template_only_publishes_stopped_install(tmp_path, monkeypatch, stop_failed):
    from hashlib import sha256
    from unittest.mock import Mock

    import dokimos.env.lifecycle as lifecycle
    from dokimos.env.vphone_cli import VphoneError
    from dokimos.pipeline.install import InstallOutcome, prepare_app_template

    ipa = make_dev_ipa(tmp_path)
    cfg = dc_replace(hermetic_config(tmp_path), vphone_root=tmp_path)
    library = tmp_path / "VMs"
    source = library / "assess-demo-1"
    source.mkdir(parents=True)
    (source / "Disk.img").touch()
    (source / "config.plist").touch()
    original = ipa.read_bytes()
    expected_name = f"app-template-{sha256(original).hexdigest()}"
    events = []
    calls = []

    def fake_run(path, config, *, allow_unsigned, deps):
        calls.append((path, allow_unsigned))
        assert path != ipa
        assert path.read_bytes() == original
        events.append("installed")
        return InstallOutcome(tmp_path, tmp_path / "manifest.json", source.name, "127.0.0.1", True)

    def fake_stop(name):
        assert name == source.name
        events.append("stopped")
        if stop_failed:
            raise VphoneError("vm stop failed", diagnosis="fixture stop failure")

    def fake_rename(name, new_name):
        assert name == source.name and new_name == expected_name
        events.append("renamed")
        source.rename(library / new_name)

    vphone = Mock(vm_stop=Mock(side_effect=fake_stop), vm_rename=Mock(side_effect=fake_rename))
    deps = dc_replace(build_deps(tmp_path), vphone=vphone)
    monkeypatch.setattr(lifecycle, "vm_image_held", lambda _: False)
    monkeypatch.setattr(install_pipeline, "run_install", fake_run)

    if stop_failed:
        with pytest.raises(VphoneError, match="vm stop failed"):
            prepare_app_template(ipa, cfg, allow_unsigned=True, deps=deps)
        assert events == ["installed", "stopped"]
        assert not (library / expected_name).exists()
    else:
        assert prepare_app_template(ipa, cfg, allow_unsigned=True, deps=deps) == expected_name
        assert prepare_app_template(ipa, cfg, allow_unsigned=True, deps=deps) == expected_name
        assert events == ["installed", "stopped", "renamed"]
        assert (library / expected_name / "Disk.img").is_file()
    assert len(calls) == 1
    assert calls[0][1] is True
    assert not calls[0][0].exists()
