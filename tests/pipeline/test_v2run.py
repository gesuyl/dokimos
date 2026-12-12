from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.run import RunAborted
from tests.pipeline.test_run_static import make_fixture_like_ipa


class _Run:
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
