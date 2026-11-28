import subprocess
from pathlib import Path

from dokimos.evidence.store import RunStore, worktree_root


def test_worktree_root_resolves_inside_repo():
    # this test runs inside the dokimos repo by definition
    root = worktree_root()
    assert root is not None and (root / "AGENTS.md").is_file()


def test_store_defaults_to_worktree_runs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # outside any git repo (pytest tmp)
    import dokimos.evidence.store as store_mod

    # NOTE: the brief sketched the fake root as Path("/repo"); macOS' root
    # filesystem is read-only, so create() below would fail there. The fake
    # root is arbitrary scaffolding — it lives under tmp_path instead.
    fake_root = tmp_path / "repo"
    monkeypatch.setattr(store_mod, "worktree_root", lambda: fake_root)
    store = store_mod.RunStore()
    assert store._base == fake_root / "runs"
    run = store.create("App")
    assert run.root.parent == fake_root / "runs"
    assert run.root.name.startswith("assess-app-")


def test_explicit_base_dir_wins(tmp_path, monkeypatch):
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: Path("/repo"))
    store = store_mod.RunStore(base_dir=tmp_path / "elsewhere")
    assert store._base == tmp_path / "elsewhere"


def test_output_from_subdirectory_is_ignored_by_git(tmp_path):
    """The intent's required test: invoking from a subdirectory must land the
    run under the repo-rooted (gitignored) runs/ tree."""
    import os
    import shutil

    root = worktree_root()
    assert root is not None
    subdir = root / "dokimos"  # any tracked subdirectory

    cwd = os.getcwd()
    os.chdir(subdir)
    try:
        store = RunStore()  # no worktree_root monkeypatch: real resolution
        run = store.create("SubdirApp")
        assert root in run.root.parents
        rel = run.root.relative_to(root)
        assert str(rel).startswith("runs/assess-subdirapp-")
    finally:
        os.chdir(cwd)
        shutil.rmtree(run.root, ignore_errors=True)  # never litter the real repo
    # .gitignore check-ignore must match the created dir (root-anchored /runs/)
    check = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", str(run.root)],
        capture_output=True,
    )
    assert check.returncode == 0, f"{run.root} is NOT gitignored — evidence leak"
