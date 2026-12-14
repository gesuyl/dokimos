from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.run import RunAborted
from tests.pipeline.test_run_static import make_fixture_like_ipa


class _Run:
    evidence = Path("/nonexistent/evidence")  # extract is faked; only needs to exist

    def write_manifest(self, manifest) -> None:
        pass


class _Store:
    def create(self, label: str) -> _Run:
        return _Run()


class _Deps:
    inspect = None
    extract = None
    checks = None


def test_vm_run_aborts_clearly_when_the_bundle_is_missing(tmp_path: Path, monkeypatch) -> None:
    import dokimos.pipeline.v2run as v2run

    monkeypatch.setattr(
        v2run, "bundle_path", lambda version, *, root=None: tmp_path / "missing" / "VPhone.bundle"
    )
    with pytest.raises(RunAborted) as excinfo:
        v2run.run_assessment_2x(
            make_fixture_like_ipa(tmp_path),
            DokimosConfig(),
            _Store(),
            allow_unsigned=True,
            source=None,
            deps=_Deps(),
        )
    assert "Core Bundle is not installed" in str(excinfo.value)
    assert "vm setup" in (excinfo.value.diagnosis or "")


def test_session_root_honours_the_config_and_the_vphone_root(tmp_path: Path) -> None:
    import dokimos.pipeline.v2run as v2run

    custom = DokimosConfig(library_root=tmp_path / "custom", vphone_root=tmp_path / "vphone")
    assert v2run._session_root(custom) == tmp_path / "custom"
    followed = DokimosConfig(library_root=None, vphone_root=tmp_path / "vphone")
    assert v2run._session_root(followed) == tmp_path / "vphone" / "machines"


class _Provenance:
    kind = "dev"
    supported = True
    notes = ""


class _Extracted:
    bundle_id = "com.x"


def test_booting_a_stopped_machine_arms_amfi_before_launching(tmp_path: Path, monkeypatch) -> None:
    # M1: a lifecycle boot of an existing-but-stopped machine must re-arm the
    # in-memory AMFI admission first, or `vphone-vm` hits "AMFI blocked vphone-vm".
    import dokimos.pipeline.v2run as v2run
    from dokimos.env.vphone2.machine import Machine

    bundle = tmp_path / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    (bundle / "Contents" / "MacOS" / "vphone-cli").write_text("x")
    monkeypatch.setattr(v2run, "bundle_path", lambda version, *, root=None: bundle)

    order: list[str] = []

    class _Cli:
        def __init__(self, core_bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return Machine(name=name, state="stopped")

        def vm_launch_detached(self, name, *, log_path):
            order.append("launch")

    monkeypatch.setattr(v2run, "VphoneCLI", _Cli)
    monkeypatch.setattr(v2run, "arm_amfi", lambda b, cli: order.append("arm") or "clean")
    monkeypatch.setattr(v2run, "_session", lambda config, machine: object())
    monkeypatch.setattr(v2run, "wait_for_guest", lambda rpc, timeout=None: False)

    class _Deps:
        inspect = staticmethod(lambda ipa: _Provenance())
        extract = staticmethod(lambda ipa, into: _Extracted())
        checks = None
        controller_factory = None

    with pytest.raises(RunAborted):
        v2run.run_assessment_2x(
            make_fixture_like_ipa(tmp_path),
            DokimosConfig(),
            _Store(),
            allow_unsigned=True,
            source=None,
            deps=_Deps(),
        )
    assert order == ["arm", "launch"]


def test_a_failed_create_is_surfaced_with_its_stage(tmp_path: Path, monkeypatch) -> None:
    # `dokimos run` builds the machine from the pinned sources when it is
    # absent; a bare "machine not found" would hide why the build failed.
    import dokimos.pipeline.v2run as v2run
    from dokimos.env.vphone2.create import CreateResult

    bundle = tmp_path / "VPhone.bundle"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    (bundle / "Contents" / "MacOS" / "vphone-cli").write_text("x")
    monkeypatch.setattr(v2run, "bundle_path", lambda version, *, root=None: bundle)

    class _Cli:
        def __init__(self, core_bundle, *, library_root, **_kwargs):
            pass

        def machine(self, name):
            return None  # the create never produced it

    class _Runner:
        def __init__(self, cli, **kwargs):
            pass

        def run(self, name, **kwargs):
            return CreateResult(False, None, "install CFW", "sudo: a password is required")

    monkeypatch.setattr(v2run, "VphoneCLI", _Cli)
    monkeypatch.setattr(v2run, "CreateRunner", _Runner)

    class _Deps:
        inspect = staticmethod(lambda ipa: _Provenance())
        extract = staticmethod(lambda ipa, into: _Extracted())
        checks = None
        controller_factory = None

    with pytest.raises(RunAborted) as excinfo:
        v2run.run_assessment_2x(
            make_fixture_like_ipa(tmp_path),
            DokimosConfig(),
            _Store(),
            allow_unsigned=True,
            source=None,
            deps=_Deps(),
        )
    assert "failed at install CFW" in str(excinfo.value)
    assert "sudo: a password is required" in str(excinfo.value)
