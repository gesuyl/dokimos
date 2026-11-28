import json
from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.run import RunAborted, run_assessment
from tests.pipeline.test_run_static import make_fixture_like_ipa


def test_bad_source_dir_aborts_before_run_dir_created(tmp_path, monkeypatch):
    created = []
    import dokimos.pipeline.run as run_mod

    class Recorder:
        def __init__(self, base_dir=None):
            created.append("constructed")

        def create(self, label):
            raise AssertionError("must not create a run dir for a bad --source")

    monkeypatch.setattr(run_mod, "RunStore", Recorder)
    with pytest.raises(RunAborted) as exc:
        run_assessment(
            make_fixture_like_ipa(tmp_path),
            DokimosConfig(),
            static_only=True,
            source=tmp_path / "nope",
        )
    assert exc.value.diagnosis
    assert created == []  # validation precedes RunStore() entirely


def _source_dir(tmp_path: Path) -> Path:
    src = tmp_path / "checkout"
    (src / "App").mkdir(parents=True)
    (src / "App" / "Login.swift").write_text(
        'let apiKey = "DOKIMOS_FX_API_2f8d1c64b09a"\nprint("login token: " + apiKey)\n'
    )
    return src


def test_manifest_source_commit_recorded_for_git_checkout(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.chdir(tmp_path)
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    src = _source_dir(tmp_path)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "user.email", "t@t"],
        ["git", "config", "user.name", "t"],
    ):
        subprocess.run(cmd, cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "src"], cwd=src, check=True, capture_output=True)
    outcome = run_assessment(
        make_fixture_like_ipa(tmp_path), DokimosConfig(), static_only=True, source=src
    )
    manifest = json.loads(outcome.manifest_path.read_text())
    assert manifest["source_commit"] and len(manifest["source_commit"]) == 40


def test_static_run_with_source_records_commit_and_scans(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    outcome = run_assessment(
        make_fixture_like_ipa(tmp_path),
        DokimosConfig(),
        static_only=True,
        source=_source_dir(tmp_path),
    )
    manifest = json.loads(outcome.manifest_path.read_text())
    assert manifest["source_commit"] is None  # tmp dir is not a git repo
    data = json.loads(outcome.findings_path.read_text())
    by_check = {c["check"]: c for c in data["checks"]}
    scan = by_check["source-scan"]
    assert scan["status"] == "ok"
    assert any(f["id"] == "source-sensitive-logging-1" for f in scan["findings"])
