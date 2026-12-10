import json
import plistlib
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from dokimos.config import DokimosConfig
from dokimos.evidence.store import RunStore, fresh_manifest
from dokimos.intake.provenance import Provenance
from dokimos.net.guest_proxy import CANARY_HOST
from dokimos.pipeline.drive import AmbiguousParse, DriveResult
from dokimos.pipeline.install import InstallAborted, InstallOutcome
from dokimos.pipeline.run import (
    AppRecovery,
    RunAborted,
    RunDeps,
    recover_app,
    run_assessment,
)
from tests.intake.test_macho import build_thin

VM_NAME = "assess-demo-1"
GUEST_IP = "192.168.64.23"
BUNDLE_ID = "com.example.demo"
CONTAINER = "/var/mobile/Containers/Data/Application/11111111-2222-3333-4444-555555555555/"

# Two HTTPS requests, one HTTP request, and the proxy canary.
DRIVE_FLOWS = [
    {"host": "api.example.demo", "scheme": "https", "id": "request-a", "status": None},
    {"host": "api.example.demo", "scheme": "https", "id": "request-a", "status": 200},
    {"host": "api.example.demo", "scheme": "https", "id": "request-b", "status": None},
    {"host": "legacy.example.demo", "scheme": "http"},
    {"host": CANARY_HOST, "scheme": "http"},
]

DYNAMIC_CHECKS = (
    "storage-plaintext",
    "keychain-protection",
    "cert-pinning",
    "cleartext-traffic",
)


def make_ipa(tmp_path: Path) -> Path:
    ipa = tmp_path / "Demo.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist",
            plistlib.dumps({"CFBundleIdentifier": BUNDLE_ID, "CFBundleExecutable": "DemoApp"}),
        )
        zf.writestr("Payload/Demo.app/DemoApp", build_thin(0))
    return ipa


def test_full_run_passes_template_opt_in_to_install(tmp_path):
    from unittest.mock import Mock

    ipa = make_ipa(tmp_path)
    config = DokimosConfig()
    install = Mock(side_effect=InstallAborted("fixture install stop", diagnosis="fixture"))

    with pytest.raises(RunAborted, match="fixture install stop"):
        run_assessment(ipa, config, reuse_template=True, deps=RunDeps(install=install))

    install.assert_called_once_with(
        ipa, config, vm_name=None, allow_unsigned=False, reuse_template=True
    )


class FakeSsh:
    def __init__(self):
        self.closed = False

    def run(self, cmd, timeout=None):
        return 0, "", ""

    def get_file(self, remote, local, timeout=None):
        local.write_bytes(b"")

    def put_file(self, local, remote):
        pass

    def close(self):
        self.closed = True


class FakeSock:
    def __init__(self):
        self.taps = []

    def tap(self, x, y):
        self.taps.append((x, y))

    def screenshot(self, path=None):
        if path:
            Path(path).write_bytes(b"")


class FakeMitm:
    def health(self):
        return {"status": "ok"}


class FakeFridaSession:
    def rpc(self, js_source):
        return self

    def call(self, name, *args):
        assert name == "enumkeychain"
        return {
            "items": [
                {
                    "service": BUNDLE_ID,
                    "account": "session",
                    "accessible": "kSecAttrAccessibleAlways",
                    "data_hex": b"token-value-1".hex(),
                },
                {
                    "service": BUNDLE_ID,
                    "account": "settings",
                    "accessible": "kSecAttrAccessibleWhenUnlocked",
                    "data_hex": None,
                },
            ]
        }


class FakeFridaHost:
    def __init__(self, healthy=True):
        self._healthy = healthy

    def healthy(self, timeout=5.0):
        return self._healthy

    def attach(self, name):
        return FakeFridaSession()


class FakeInstall:
    """Spine stand-in for run_install: same artifacts (run dir + manifest),
    with the manifest fields only the real spine can know."""

    def __init__(self, guest_ip=GUEST_IP):
        self.guest_ip = guest_ip

    def __call__(self, ipa_path, config, *, vm_name=None, allow_unsigned=False):
        run = RunStore().create(ipa_path.stem)
        manifest = fresh_manifest()
        manifest.provenance_kind = "dev"
        manifest.vm_name = vm_name or VM_NAME
        manifest.guest_ip = self.guest_ip
        manifest.ios_version = "26.1"
        manifest.mitm_mode = "adopted"
        manifest.mitm_pid = 4242
        manifest.traffic_verified = True
        run.write_manifest(manifest)
        run.write_meta({"vm_name": manifest.vm_name, "guest_ip": self.guest_ip})
        return InstallOutcome(run.root, run.manifest_path, manifest.vm_name, self.guest_ip, True)


def fake_snapshot(ssh, container, out):
    """Fixture-shaped storage snapshot: the after image alone gains a token
    file and a token plist key, so the real diff flags exactly those."""
    image = {
        "container": container,
        "files": [{"path": f"{container}Documents/existing.bin", "size": 3, "sha256": "aa"}],
        "texts": {},
        "plists": {},
    }
    if out.name == "after.json":
        image["files"].append(
            {"path": f"{container}Documents/session.json", "size": 42, "sha256": "bb"}
        )
        image["texts"]["Documents/session.json"] = '{"api_token": "tok_2f8d1c64b09a45de"}'
        image["plists"]["Library/Preferences/com.example.demo.plist"] = {
            "auth_token": "sk_live_2f8d1c64b09a45de",
            "theme": "dark",
        }
    out.write_text(json.dumps(image))
    return out


def _ok_drive(
    ssh,
    sock,
    mitm,
    bundle_id,
    steps,
    run,
    ipa_path=None,
    process_marker=None,
    frida=None,
    sudo_password=None,
    **kwargs,
):
    return DriveResult(flows=list(DRIVE_FLOWS), screenshots=())


def test_control_2x_delegates_to_the_v2_pipeline(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)
    import dokimos.pipeline.v2run as v2run

    seen: dict[str, object] = {}

    def fake(ipa_path, config, store, *, allow_unsigned, source, deps, vm_name=None):
        seen.update(control=config.control, vm_name=vm_name, allow_unsigned=allow_unsigned)
        return "2X-SENTINEL"

    monkeypatch.setattr(v2run, "run_assessment_2x", fake)
    result = run_assessment(
        make_ipa(tmp_path),
        DokimosConfig(control="2x"),
        vm_name="Durian",
        deps=build_deps(),
    )
    assert result == "2X-SENTINEL"
    assert seen == {"control": "2x", "vm_name": "Durian", "allow_unsigned": False}


class FakeTrust:
    def __init__(self, fail=False):
        self.calls = 0
        self.seen: dict[str, object] = {}
        self.fail = fail

    def __call__(self, ssh, controller, *, confdir, proxy_host, proxy_port):
        self.calls += 1
        self.seen = {
            "confdir": confdir,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
        }
        from dokimos.net.guest_proxy import TrustOutcome, _summarize_system_profile

        if self.fail:
            raise RuntimeError("bundle append failed")
        profile_state = {
            "profile": "yes",
            "trust_toggle": "unread: no static read on this build",
            "ca_identity": "unread: keychain rows encrypted (cenc=3)",
        }
        return TrustOutcome(
            cli_trust=True,
            cli_verified=True,
            system_profile=_summarize_system_profile(profile_state, "sha256:stub", None),
            canary=True,
            ca_fingerprint="sha256:stub",
            profile_state=profile_state,
            gui_probe=None,
            errors=None,
        )


def _ok_recover(ssh, bundle_id, *, marker=None, frida_host=None):
    return AppRecovery(True, "fake", "app relaunched for app-dependent checks (fake)")


def build_deps(*, drive=None, frida_healthy=True, ssh=None, trust=None, recover=None):
    return RunDeps(
        install=FakeInstall(),
        inspect=lambda path: Provenance("dev", 0, BUNDLE_ID, None, ""),
        reconnect=lambda config, vm_name, run_logs: ssh or FakeSsh(),
        locate=lambda ssh_, bundle_id: CONTAINER if bundle_id == BUNDLE_ID else None,
        snapshot=fake_snapshot,
        trust=trust,
        drive=drive or _ok_drive,
        frida_factory=lambda guest_ip: FakeFridaHost(healthy=frida_healthy),
        sock_factory=lambda vm_name, config: FakeSock(),
        controller_factory=lambda: FakeMitm(),
        recover_app=recover or _ok_recover,
    )


def _hermetic(monkeypatch, tmp_path):
    import dokimos.evidence.store as store_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)  # CWD fallback in tests
    monkeypatch.setattr("dokimos.pipeline.run._nat_toward_guest", lambda *_: "192.168.64.1")


def _findings(outcome):
    return json.loads(outcome.findings_path.read_text())


def test_full_run_confirms_dynamic_checks_over_real_check_modules(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=build_deps())

    assert outcome.vm_name == VM_NAME
    assert outcome.report_path.is_file() and outcome.findings_path.is_file()
    data = _findings(outcome)
    by_check = {c["check"]: c for c in data["checks"]}

    storage = by_check["storage-plaintext"]
    assert storage["status"] == "ok"
    titles = [f["title"] for f in storage["findings"]]
    assert any("Documents/session.json" in t for t in titles)
    assert any("preference 'auth_token'" in t for t in titles)
    assert all(f["status"] == "confirmed" for f in storage["findings"])

    keychain = by_check["keychain-protection"]
    assert keychain["status"] == "ok"
    assert [f for f in keychain["findings"] if f["status"] == "confirmed"], (
        "the Always-accessible fixture item must be a confirmed finding"
    )

    pinning = by_check["cert-pinning"]
    assert pinning["status"] == "ok"
    assert len(pinning["findings"]) == 1
    assert "api.example.demo" in pinning["findings"][0]["title"]
    assert pinning["findings"][0]["status"] == "needs-manual-review"
    assert "HTTPS requests during VM drive: 2" in pinning["findings"][0]["preview"]

    cleartext = by_check["cleartext-traffic"]
    assert cleartext["status"] == "ok"
    assert len(cleartext["findings"]) == 1
    assert "legacy.example.demo" in cleartext["findings"][0]["title"]
    assert cleartext["findings"][0]["status"] == "needs-manual-review"

    # --source not passed: source-scan must be SKIPPED (never absent) in the full run too.
    scan = by_check["source-scan"]
    assert scan["status"] == "skipped" and "source" in scan["reason"]

    # Install's environment record survives the run's manifest round-trip.
    assert data["manifest"]["vm_name"] == VM_NAME
    assert data["manifest"]["mitm_mode"] == "adopted"
    assert data["manifest"]["drive_status"] is None
    assert data["manifest"]["transport"] == "direct"
    root = outcome.run_dir
    assert (root / "evidence" / "storage" / "diff.json").is_file()
    assert (root / "evidence" / "keychain" / "items.json").is_file()
    requests = json.loads((root / "evidence" / "network" / "drive-flows.json").read_text())
    assert requests == DRIVE_FLOWS[1:]


def test_full_run_records_the_guest_state_source_and_event_timeline(tmp_path, monkeypatch):
    """Under the push stream the run records which source backed the drive and
    appends each accepted event to evidence/sensing/events.jsonl."""
    _hermetic(monkeypatch, tmp_path)

    def streaming_drive(
        ssh, sock, mitm, bundle_id, steps, run, *, sense_state=None, event_sink=None, **kwargs
    ):
        if sense_state is not None:
            sense_state["guest_state"] = "stream"
        if event_sink is not None:
            from dokimos.env.sense import GuestEvent

            event_sink(
                GuestEvent(
                    kind="tree_ready",
                    t_guest=1.0,
                    t_host=2.0,
                    data={"type": "tree_ready", "labels": 3},
                )
            )
        return DriveResult(flows=list(DRIVE_FLOWS), screenshots=())

    outcome = run_assessment(
        make_ipa(tmp_path),
        DokimosConfig(guest_state="stream"),
        deps=build_deps(drive=streaming_drive),
    )
    manifest = json.loads(outcome.manifest_path.read_text())
    assert manifest["guest_state"] == "stream"

    lines = (outcome.run_dir / "evidence" / "sensing" / "events.jsonl").read_text().splitlines()
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["kind"] == "tree_ready"
    assert event["t_guest"] == 1.0 and event["t_host"] == 2.0
    assert event["data"]["labels"] == 3


def test_full_run_flushes_preferences_before_the_after_snapshot(tmp_path, monkeypatch):
    """The after snapshot must read the plist AFTER cfprefsd is asked to flush:
    the before snapshot runs first, then the flush, then the after snapshot."""
    _hermetic(monkeypatch, tmp_path)

    class RecordingSsh(FakeSsh):
        def __init__(self):
            super().__init__()
            self.commands: list[str] = []

        def run(self, cmd, timeout=None):
            self.commands.append(cmd)
            return 0, "", ""

    ssh = RecordingSsh()
    flushes_at_snapshot: list[int] = []

    def snapshot(ssh_, container, out):
        flushes_at_snapshot.append(sum(1 for c in ssh.commands if "cfprefsd" in c))
        return fake_snapshot(ssh_, container, out)

    deps = build_deps(ssh=ssh)
    deps.snapshot = snapshot
    run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    assert flushes_at_snapshot == [0, 1], (
        "the before snapshot runs before the flush; the after snapshot after it"
    )


def test_drive_abort_skips_dynamic_checks_and_records_inspection_guidance(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)

    def aborting_drive(
        ssh,
        sock,
        mitm,
        bundle_id,
        steps,
        run,
        ipa_path=None,
        process_marker=None,
        frida=None,
        sudo_password=None,
        **kwargs,
    ):
        exc = AmbiguousParse(
            "screen sat in the ambiguous band for 5 consecutive readable frames",
            diagnosis=(
                "UI parse ambiguous. Inspect the VM window and the saved frames — " + "x" * 250
            ),
        )
        exc.flows = list(DRIVE_FLOWS[:1])  # as the real run_drive attaches them
        raise exc

    # The aborting fake attaches the capture window's partial flows to the
    # exception, exactly as the real run_drive does.
    deps = build_deps(drive=aborting_drive)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    data = _findings(outcome)
    by_check = {c["check"]: c for c in data["checks"]}
    for name in DYNAMIC_CHECKS:
        assert by_check[name]["status"] == "skipped", f"{name} must degrade, not run"
        assert "'app'" in by_check[name]["reason"]

    status = data["manifest"]["drive_status"]
    assert status.startswith("aborted:") and "Inspect the VM window" in status
    assert status.endswith("…"), "truncation must be labeled, never silent"
    assert len(status) <= 292  # "aborted: " + the step + 280 chars + ellipsis
    report = outcome.report_path.read_text()
    assert "aborted:" in report and "Inspect the VM window" in report

    # Static trio still ran; the run never aborts wholesale.
    assert by_check["hardcoded-secrets"]["status"] == "ok"
    assert outcome.vm_name == VM_NAME

    abort_flows = json.loads(
        (outcome.run_dir / "evidence" / "network" / "drive-abort-flows.json").read_text()
    )
    assert abort_flows == DRIVE_FLOWS[:1]


def test_drive_abort_with_verified_app_still_runs_app_checks(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)

    def aborting_drive(
        ssh,
        sock,
        mitm,
        bundle_id,
        steps,
        run,
        ipa_path=None,
        process_marker=None,
        frida=None,
        sudo_password=None,
        **kwargs,
    ):
        exc = AmbiguousParse("screen sat in the ambiguous band", diagnosis="UI parse ambiguous")
        exc.flows = list(DRIVE_FLOWS[:1])
        # The process-marker launch was verified before the abort: CAP_APP is
        # granted from this flag, so the app-dependent checks run.
        exc.app_verified = True
        raise exc

    outcome = run_assessment(
        make_ipa(tmp_path), DokimosConfig(), deps=build_deps(drive=aborting_drive)
    )
    data = _findings(outcome)
    by_check = {c["check"]: c for c in data["checks"]}
    for name in DYNAMIC_CHECKS:
        assert by_check[name]["status"] != "skipped", f"{name} must run on the pre-abort state"
    report = outcome.report_path.read_text()
    assert "UI drive did not complete" in report
    assert data["manifest"]["drive_status"].startswith("aborted:")
    # The recovery step is recorded; the app was confirmed live before checks.
    recovery_note = (outcome.run_dir / "evidence" / "checks" / "app-recovery.txt").read_text()
    assert "app-dependent checks" in recovery_note


def test_drive_abort_with_failed_recovery_skips_keychain_not_errors(tmp_path, monkeypatch):
    """When the app cannot be re-established after an abort, keychain SKIPS for
    the missing live-app capability (visible) instead of ERRORING; the checks
    that only need the pre-abort state still run."""

    def aborting_drive(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
        exc = AmbiguousParse("screen sat in the ambiguous band", diagnosis="UI parse ambiguous")
        exc.flows = list(DRIVE_FLOWS[:1])
        exc.app_verified = True  # the launch was verified before the abort
        raise exc

    def dead_recover(ssh, bundle_id, *, marker=None, frida_host=None):
        return AppRecovery(False, None, "relaunch failed: GuestError: no process")

    _hermetic(monkeypatch, tmp_path)
    deps = build_deps(drive=aborting_drive, recover=dead_recover)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    by_check = {c["check"]: c for c in _findings(outcome)["checks"]}
    keychain = by_check["keychain-protection"]
    assert keychain["status"] == "skipped"
    assert "app-live" in keychain["reason"]
    for name in ("storage-plaintext", "cert-pinning", "cleartext-traffic"):
        assert by_check[name]["status"] != "skipped", f"{name} only needs the pre-abort state"
    recovery_note = (outcome.run_dir / "evidence" / "checks" / "app-recovery.txt").read_text()
    assert "relaunch failed" in recovery_note


def test_recover_app_short_circuits_when_the_process_is_already_running(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "dokimos.env.guest.launch_app",
        lambda *a, **k: calls.append(a) or {"route": "uiopen"},
    )
    ssh = _PsSsh(alive=True)
    outcome = recover_app(ssh, BUNDLE_ID, marker="DemoApp", frida_host=None)
    assert (outcome.running, outcome.route) == (True, "already-running")
    assert calls == [], "a live process is never relaunched"


def test_recover_app_relaunches_when_the_process_is_gone(monkeypatch):
    calls = []

    def fake_launch(ssh, bundle_id, frida_host=None, **kwargs):
        calls.append((bundle_id, kwargs.get("marker")))
        return {"route": "uiopen"}

    monkeypatch.setattr("dokimos.env.guest.launch_app", fake_launch)
    outcome = recover_app(_PsSsh(alive=False), BUNDLE_ID, marker="DemoApp", frida_host=None)
    assert (outcome.running, outcome.route) == (True, "uiopen")
    assert calls == [(BUNDLE_ID, "DemoApp")]


def test_recover_app_never_raises_on_a_failed_relaunch(monkeypatch):
    from dokimos.env.guest import GuestError

    def boom(*a, **k):
        raise GuestError("no process appeared")

    monkeypatch.setattr("dokimos.env.guest.launch_app", boom)
    outcome = recover_app(_PsSsh(alive=False), BUNDLE_ID, marker="DemoApp", frida_host=None)
    assert outcome.running is False and outcome.route is None
    assert "relaunch failed" in outcome.detail


class FakeRecoverFrida:
    """Frida host shaped for recover_app: a scripted attach() outcome sequence
    (True = attaches, False = hangs/times out) plus spawn/resume recording."""

    def __init__(self, attach_seq):
        self._seq = list(attach_seq)
        self._reads = 0
        self.attached: list[str] = []
        self.spawned: list[list[str]] = []
        self.resumed: list[int] = []

    def attach(self, name):
        self.attached.append(name)
        ok = self._seq[min(self._reads, len(self._seq) - 1)]
        self._reads += 1
        if not ok:
            raise RuntimeError("attach timeout")
        return SimpleNamespace(close=lambda: None)

    def spawn(self, programs):
        self.spawned.append(programs)
        return 777

    def resume(self, pid):
        self.resumed.append(pid)


def test_recover_app_short_circuits_when_already_attachable(monkeypatch):
    monkeypatch.setattr("dokimos.pipeline.run._RECOVER_SETTLE", 0.0)
    host = FakeRecoverFrida([True])
    outcome = recover_app(_PsSsh(alive=True), BUNDLE_ID, marker="DemoApp", frida_host=host)
    assert (outcome.running, outcome.route) == (True, "attachable")
    assert host.spawned == []


def test_recover_app_respawns_an_unattachable_app(monkeypatch):
    """The live DVIA case: the app is up (even frontmost) but a frida attach
    hangs, so recovery must spawn a fresh, attachable instance."""
    monkeypatch.setattr("dokimos.pipeline.run._RECOVER_SETTLE", 0.0)
    host = FakeRecoverFrida([False, True])  # hangs, then attachable after the respawn
    outcome = recover_app(_PsSsh(alive=True), BUNDLE_ID, marker="DemoApp", frida_host=host)
    assert (outcome.running, outcome.route) == (True, "respawned")
    assert host.spawned == [[BUNDLE_ID]] and host.resumed == [777]
    assert host.attached == ["DemoApp", "DemoApp"]


def test_recover_app_reports_failure_when_respawn_fails(monkeypatch):
    monkeypatch.setattr("dokimos.pipeline.run._RECOVER_SETTLE", 0.0)

    class DeadHost(FakeRecoverFrida):
        def spawn(self, programs):
            raise RuntimeError("spawn denied")

    outcome = recover_app(
        _PsSsh(alive=True), BUNDLE_ID, marker="DemoApp", frida_host=DeadHost([False])
    )
    assert outcome.running is False and "respawn failed" in outcome.detail


def test_recover_app_reports_failure_when_still_unattachable(monkeypatch):
    monkeypatch.setattr("dokimos.pipeline.run._RECOVER_SETTLE", 0.0)
    host = FakeRecoverFrida([False, False])
    outcome = recover_app(_PsSsh(alive=True), BUNDLE_ID, marker="DemoApp", frida_host=host)
    assert outcome.running is False and "even after a respawn" in outcome.detail


class _PsSsh:
    """A process-table stub: the marker answers per `alive`."""

    def __init__(self, alive: bool):
        self.alive = alive

    def run(self, cmd, timeout=None):
        if "ps ax" in cmd:
            return (0, "  885 ?? Rs 0:01 /…/DemoApp\n" if self.alive else "", "")
        return 0, "", ""


def test_frida_unhealthy_skips_keychain_and_run_still_succeeds(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)
    deps = build_deps(frida_healthy=False)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    data = _findings(outcome)
    by_check = {c["check"]: c for c in data["checks"]}
    keychain = by_check["keychain-protection"]
    assert keychain["status"] == "skipped"
    assert keychain["reason"] == "missing capabilities: ['keychain']"
    for name in ("storage-plaintext", "cert-pinning", "cleartext-traffic"):
        assert by_check[name]["status"] == "ok", f"{name} must not depend on frida"
    assert outcome.report_path.is_file()
    assert data["manifest"]["drive_status"] is None


def test_post_install_env_failure_aborts_with_diagnosis_and_keeps_manifest(tmp_path, monkeypatch):
    """Degradation covers drive/frida only; a dead guest connection is an
    environment failure — the run aborts with the cause's diagnosis and the
    spine's manifest stands in the run dir (AGENTS.md: env failure, not a
    check result)."""
    from dokimos.env.ssh import SshError
    from dokimos.pipeline.run import RunAborted

    _hermetic(monkeypatch, tmp_path)

    def dead_guest(config, vm_name, run_logs):
        raise SshError("guest ssh died", diagnosis="sshd restarted mid-boot — re-resolve")

    deps = build_deps()
    deps.reconnect = dead_guest
    with pytest.raises(RunAborted) as exc:
        run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)
    assert "re-resolve" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "install's manifest must stand after a post-install abort"


def test_static_only_skips_dynamic_checks(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import json

    import dokimos.evidence.store as store_mod
    from dokimos.config import DokimosConfig
    from dokimos.pipeline.run import run_assessment
    from tests.pipeline.test_run_static import make_fixture_like_ipa

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    outcome = run_assessment(make_fixture_like_ipa(tmp_path), DokimosConfig(), static_only=True)
    data = json.loads(outcome.findings_path.read_text())
    by_check = {c["check"]: c for c in data["checks"]}
    dyn = (
        "storage-plaintext",
        "keychain-protection",
        "cert-pinning",
        "cleartext-traffic",
        "source-scan",
    )
    for name in dyn:
        assert by_check[name]["status"] == "skipped", (
            f"{name} must be SKIPPED (never absent) in static-only runs"
        )


def test_trust_seam_runs_between_install_and_drive_and_records_outcome(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)

    order = []

    class OrderingInstall(FakeInstall):
        def __call__(self, *a, **kw):
            order.append("install")
            return super().__call__(*a, **kw)

    class OrderingDrive:
        def __call__(
            self,
            ssh,
            sock,
            mitm,
            bundle_id,
            steps,
            run,
            ipa_path=None,
            process_marker=None,
            frida=None,
            sudo_password=None,
            **kwargs,
        ):
            order.append("drive")
            return _ok_drive(ssh, sock, mitm, bundle_id, steps, run)

    trust = FakeTrust()
    deps = build_deps(drive=OrderingDrive(), trust=trust)
    deps.install = OrderingInstall()
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    assert order == ["install", "drive"]
    assert trust.calls == 1
    recorded = json.loads((outcome.run_dir / "evidence" / "network" / "trust.json").read_text())
    assert recorded["gui_probe"] == "HTTPS observed during VM drive; app attribution unavailable"
    assert "VM HTTPS observation: HTTPS observed during VM drive" in recorded["system_profile"]
    assert recorded["cli_trust"] is True
    assert recorded["canary"] is True
    assert recorded["ca_fingerprint"] == "sha256:stub"
    assert recorded["profile_state"]["profile"] == "yes"
    assert recorded["errors"] is None
    # the run still produces its full output with trust recorded
    assert outcome.report_path.is_file()


def test_gui_probe_records_vm_https_observation(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)

    def drive_with(flows):
        def _drive(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
            return DriveResult(flows=list(flows), screenshots=())

        return _drive

    http_only = [
        {"host": "legacy.example.demo", "scheme": "http"},
        {"host": CANARY_HOST, "scheme": "http"},
    ]
    outcome = run_assessment(
        make_ipa(tmp_path), DokimosConfig(), deps=build_deps(drive=drive_with(http_only))
    )
    recorded = json.loads((outcome.run_dir / "evidence" / "network" / "trust.json").read_text())
    assert recorded["gui_probe"] == "no HTTPS observed during VM drive"
    assert "VM HTTPS observation: no HTTPS observed during VM drive" in recorded["system_profile"]

    with_https = http_only + [{"host": "background.example.demo", "scheme": "https"}]
    outcome = run_assessment(
        make_ipa(tmp_path), DokimosConfig(), deps=build_deps(drive=drive_with(with_https))
    )
    recorded = json.loads((outcome.run_dir / "evidence" / "network" / "trust.json").read_text())
    assert recorded["gui_probe"] == "HTTPS observed during VM drive; app attribution unavailable"
    assert "VM HTTPS observation: HTTPS observed during VM drive" in recorded["system_profile"]


def test_gui_probe_stays_not_run_when_the_drive_aborted(tmp_path, monkeypatch):
    """Final-review I1: the gui_probe verdict belongs to a COMPLETED drive —
    an aborted drive means the probe never ran, so trust.json keeps the
    seam's gui_probe None (not-run) even when the abort window holds app
    https flows: an environment failure is never a check failure (AGENTS.md);
    the abort itself is recorded in manifest.drive_status."""
    _hermetic(monkeypatch, tmp_path)

    def aborting_drive(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
        exc = AmbiguousParse("ambiguous", diagnosis="UI parse ambiguous. Inspect")
        exc.flows = list(DRIVE_FLOWS[:1])  # app https captured BEFORE the abort
        raise exc

    deps = build_deps(drive=aborting_drive, trust=FakeTrust())
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    recorded = json.loads((outcome.run_dir / "evidence" / "network" / "trust.json").read_text())
    assert recorded["gui_probe"] is None, "a probe that never ran reports no verdict"
    assert "not run" in recorded["system_profile"]
    assert _findings(outcome)["manifest"]["drive_status"].startswith("aborted:")


def test_gui_probe_left_unwritten_when_the_trust_seam_failed(tmp_path, monkeypatch):
    """No trust outcome ⇒ no trust.json ⇒ nothing to rewrite: the fill never
    invents an outcome the seam did not record (the ERROR artifact stands)."""
    _hermetic(monkeypatch, tmp_path)
    deps = build_deps(trust=FakeTrust(fail=True))
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)
    assert not (outcome.run_dir / "evidence" / "network" / "trust.json").exists()
    assert (outcome.run_dir / "evidence" / "network" / "trust.ERROR.txt").is_file()


def test_trust_seam_passes_the_dokimos_confdir(tmp_path, monkeypatch):
    from dokimos.config import mitm_confdir

    _hermetic(monkeypatch, tmp_path)
    config = DokimosConfig()
    trust = FakeTrust()
    run_assessment(make_ipa(tmp_path), config, deps=build_deps(trust=trust))
    assert trust.seen["confdir"] == mitm_confdir(config)
    assert trust.seen["proxy_port"] == config.proxy.listen_port


def test_default_trust_seam_resolves_the_shared_prep_callable(tmp_path, monkeypatch):
    """WIRING PIN: with NO injected trust seam, the full run must resolve and
    consume dokimos.net.guest_proxy.prepare_guest_network — against a minimal
    fake guest it DEGRADES (failures land in the outcome's errors) and still
    writes the same trust.json shape. A seam that silently resolved to the old
    configure_guest_trust (ca_pem= kwarg) would TypeError here."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)  # hermetic confdir + no ambient CA
    _hermetic(monkeypatch, tmp_path)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=build_deps(trust=None))

    recorded = json.loads((outcome.run_dir / "evidence" / "network" / "trust.json").read_text())
    assert set(recorded) == {
        "cli_trust",
        "cli_verified",
        "system_profile",
        "canary",
        "ca_fingerprint",
        "profile_state",
        "gui_probe",
        "errors",
    }
    # the minimal fake guest degrades honestly — recorded, never fatal
    assert recorded["errors"], "the fake ssh's failures must land in errors, not vanish"
    assert recorded["profile_state"]["profile"].startswith("unread:")
    assert outcome.report_path.is_file()


def test_trust_failure_degrades_and_is_recorded_never_fatal(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)
    deps = build_deps(trust=FakeTrust(fail=True))
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    err = outcome.run_dir / "evidence" / "network" / "trust.ERROR.txt"
    assert err.is_file() and "bundle append failed" in err.read_text()
    # checks still ran — the pinning check reports unproven TLS on its own
    data = _findings(outcome)
    assert data["checks"], "the run must complete and report checks despite trust failure"


def test_run_passes_process_marker_and_frida_handle_to_drive(tmp_path, monkeypatch):
    _hermetic(monkeypatch, tmp_path)

    seen: dict[str, object] = {}
    host = FakeFridaHost()

    def recording_drive(
        ssh,
        sock,
        mitm,
        bundle_id,
        steps,
        run,
        ipa_path=None,
        process_marker=None,
        frida=None,
        sudo_password=None,
        **kwargs,
    ):
        seen["marker"] = process_marker
        seen["frida"] = frida
        return _ok_drive(ssh, sock, mitm, bundle_id, steps, run)

    deps = build_deps(drive=recording_drive)
    deps.frida_factory = lambda guest_ip: host
    run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)
    assert seen["marker"] == "DemoApp", (
        "the marker is the CFBundleExecutable file name the ps poll greps for"
    )
    assert seen["frida"] is host, "the drive reads elements through the checks' own handle"


def test_abort_flow_stash_write_failure_degrades_not_aborts(tmp_path, monkeypatch):
    """Audit P1-3a: if the drive-abort-flows.json write raises inside the
    except block, the run must still complete degraded (drive_status set,
    dynamic checks skipped) — never convert to a wholesale abort."""
    _hermetic(monkeypatch, tmp_path)

    def aborting_drive(
        ssh,
        sock,
        mitm,
        bundle_id,
        steps,
        run,
        ipa_path=None,
        process_marker=None,
        frida=None,
        sudo_password=None,
        **kwargs,
    ):
        exc = AmbiguousParse("ambiguous", diagnosis="UI parse ambiguous. Inspect")
        exc.flows = list(DRIVE_FLOWS[:1])
        raise exc

    import dokimos.pipeline.run as run_mod

    real_artifact = run_mod.RunDir.artifact

    def exploding_artifact(self, rel_path):
        if rel_path == "network/drive-abort-flows.json":
            raise OSError("disk full")
        return real_artifact(self, rel_path)

    monkeypatch.setattr(run_mod.RunDir, "artifact", exploding_artifact)
    deps = build_deps(drive=aborting_drive)
    outcome = run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)

    data = _findings(outcome)
    assert data["manifest"]["drive_status"].startswith("aborted:")
    by_check = {c["check"]: c for c in data["checks"]}
    for name in DYNAMIC_CHECKS:
        assert by_check[name]["status"] == "skipped", f"{name} must degrade, not run"
    err = outcome.run_dir / "evidence" / "network" / "drive-abort-flows.ERROR.txt"
    assert err.is_file() and "disk full" in err.read_text()


def run_full_with(tmp_path, monkeypatch, deps):
    """Run a full assessment with these deps; return the RunOutcome."""
    _hermetic(monkeypatch, tmp_path)
    return run_assessment(make_ipa(tmp_path), DokimosConfig(), deps=deps)


def run_full_manifest(tmp_path, monkeypatch, deps):
    """Run a full assessment; return the written manifest (drive_status)."""
    outcome = run_full_with(tmp_path, monkeypatch, deps)
    import json as _json

    return _json.loads(outcome.manifest_path.read_text())


REPLACEMENT_VM = "assess-replacement"


def _prepare_retry_fixture(monkeypatch, deps):
    from unittest.mock import Mock

    installs = []
    initial_install = FakeInstall()
    replacement_install = FakeInstall(guest_ip="192.0.2.10")

    def install(ipa_path, config, **kwargs):
        if installs:
            outcome = replacement_install(ipa_path, config, **{**kwargs, "vm_name": REPLACEMENT_VM})
        else:
            outcome = initial_install(ipa_path, config, **kwargs)
        installs.append(outcome)
        return outcome

    vphone = Mock()
    monkeypatch.setattr("dokimos.env.vphone_cli.VphoneCLI", lambda **kwargs: vphone)
    deps.install = install
    return installs, vphone


def test_input_channel_dead_retries_on_a_fresh_clone(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from dokimos.pipeline.drive import InputChannelDead

    attempts = []
    hosts = []
    ssh_by_vm = {}
    snapshots = []
    old_container, new_container = CONTAINER, "/var/mobile/replacement/"

    def drive(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
        attempts.append(run)
        if len(attempts) == 1:
            raise InputChannelDead("wedged at boot", diagnosis="retry on a fresh clone")
        return _ok_drive(ssh, sock, mitm, bundle_id, steps, run)

    def frida_factory(guest_ip):
        host = FakeFridaHost(healthy=not hosts)
        host.close = Mock()
        hosts.append(host)
        return host

    def reconnect(config, vm_name, run_logs):
        ssh = FakeSsh()
        ssh_by_vm[vm_name] = ssh
        return ssh

    def snapshot(ssh, container, out):
        snapshots.append((container, out))
        return fake_snapshot(ssh, container, out)

    deps = build_deps(drive=drive)
    deps.frida_factory = frida_factory
    deps.reconnect = reconnect
    deps.locate = lambda ssh, _: old_container if ssh is ssh_by_vm[VM_NAME] else new_container
    deps.snapshot = snapshot
    installs, vphone = _prepare_retry_fixture(monkeypatch, deps)
    outcome = run_full_with(tmp_path, monkeypatch, deps)

    assert len(installs) == len(attempts) == 2
    vphone.vm_stop.assert_called_once_with(VM_NAME)
    vphone.vm_delete.assert_called_once_with(VM_NAME)
    assert all(ssh.closed for ssh in ssh_by_vm.values())
    for host in hosts:
        host.close.assert_called_once()
    old, new = installs
    assert old.run_dir != new.run_dir == outcome.run_dir
    assert "retry on a fresh clone" in json.loads(old.manifest_path.read_text())["drive_status"]
    assert new.run_dir.name in (old.run_dir / "evidence/network/drive-input-retry.txt").read_text()
    assert [container for container, _ in snapshots] == [
        old_container,
        new_container,
        new_container,
    ]
    assert all(path.is_relative_to(new.run_dir) for _, path in snapshots[1:])
    report = _findings(outcome)
    assert outcome.vm_name == report["manifest"]["vm_name"] == REPLACEMENT_VM
    assert report["manifest"]["guest_ip"] == new.guest_ip
    keychain = next(row for row in report["checks"] if row["check"] == "keychain-protection")
    assert keychain["status"] == "skipped"
    assert "keychain" in keychain["reason"]


def test_input_channel_dead_twice_degrades(tmp_path, monkeypatch):
    from dokimos.pipeline.drive import InputChannelDead

    def always_dead(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
        raise InputChannelDead("wedged", diagnosis="wedge")

    deps = build_deps(drive=always_dead)
    installs, vphone = _prepare_retry_fixture(monkeypatch, deps)
    manifest = run_full_manifest(tmp_path, monkeypatch, deps)
    assert len(installs) == 2
    vphone.vm_delete.assert_called_once_with(VM_NAME)
    assert manifest["vm_name"] == REPLACEMENT_VM
    assert "wedge" in (manifest.get("drive_status") or "")


def test_non_input_abort_never_triggers_the_retry(tmp_path, monkeypatch):
    from dokimos.pipeline.drive import DriveAborted

    def aborting(ssh, sock, mitm, bundle_id, steps, run, **kwargs):
        raise DriveAborted("other", diagnosis="other")

    deps = build_deps(drive=aborting)
    installs, vphone = _prepare_retry_fixture(monkeypatch, deps)
    run_full_manifest(tmp_path, monkeypatch, deps)
    assert len(installs) == 1
    vphone.vm_delete.assert_not_called()


def test_caller_vm_is_never_replaced_on_input_failure(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from dokimos.pipeline.drive import InputChannelDead

    _hermetic(monkeypatch, tmp_path)
    drive = Mock(side_effect=InputChannelDead("wedged", diagnosis="fixture input failure"))
    discard_vm = Mock(side_effect=AssertionError("must preserve the caller VM"))
    monkeypatch.setattr("dokimos.env.vphone_cli.VphoneCLI", discard_vm)
    deps = build_deps(drive=drive)

    result = run_assessment(make_ipa(tmp_path), DokimosConfig(), vm_name=VM_NAME, deps=deps)

    discard_vm.assert_not_called()
    drive.assert_called_once()
    assert result.vm_name == VM_NAME
    assert "fixture input failure" in _findings(result)["manifest"]["drive_status"]


def test_full_assessment_reuses_provenance_returned_by_install(tmp_path, monkeypatch):
    from dataclasses import replace
    from unittest.mock import Mock

    from dokimos.intake.profile import ProfileInfo

    profile = ProfileInfo("Dev", "Example", None, True, False, 1, f"TEAM.{BUNDLE_ID}")
    provenance = Provenance("dev", 0, BUNDLE_ID, profile, "")
    deps = build_deps()
    base_install = FakeInstall()
    deps.install = lambda *args, **kwargs: replace(
        base_install(*args, **kwargs),
        provenance=provenance,
    )
    deps.inspect = Mock(side_effect=AssertionError("IPA was already inspected"))

    outcome = run_full_with(tmp_path, monkeypatch, deps)

    deps.inspect.assert_not_called()
    report = _findings(outcome)
    entitlements = next(row for row in report["checks"] if row["check"] == "entitlements-audit")
    assert "entitlements-inventory" in {finding["id"] for finding in entitlements["findings"]}
    assert "entitlements-bundle-mismatch" not in {
        finding["id"] for finding in entitlements["findings"]
    }
