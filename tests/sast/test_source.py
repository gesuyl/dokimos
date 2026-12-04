import subprocess
from pathlib import Path

import pytest

from dokimos.sast.source import (
    MAX_FILE_BYTES,
    enumerate_sources,
    record_source_commit,
)


def _tree(root: Path) -> None:
    (root / "App").mkdir(parents=True)
    (root / "App" / "Main.swift").write_text("let a = 1\n")
    (root / "App" / "Util.swift").write_text("let b = 2\n")
    (root / "Pods" / "Dep").mkdir(parents=True)
    (root / "Pods" / "Dep" / "Dep.swift").write_text("pod code\n")
    (root / "AppTests").mkdir()
    (root / "AppTests" / "MainTests.swift").write_text("tests\n")
    (root / "App.xcodeproj").mkdir()
    (root / "App.xcodeproj" / "project.pbxproj").write_text("x")
    (root / "Vendor").mkdir()
    (root / "Vendor" / "V.swift").write_text("vendored\n")


def test_enumeration_excludes_defaults_and_tests(tmp_path):
    _tree(tmp_path)
    inv = enumerate_sources(tmp_path)
    rels = [p.relative_to(tmp_path).as_posix() for p in inv.files]
    # Vendor is NOT a default exclude (spec: it is the [sast] exclude knob's
    # example), so it must survive the defaults and stay in the inventory.
    assert rels == ["App/Main.swift", "App/Util.swift", "Vendor/V.swift"]


def test_extra_excludes_are_additive(tmp_path):
    _tree(tmp_path)
    # "Util.swift" matches a file path component (spec: exclusions match any
    # path component, not only directory names).
    inv = enumerate_sources(tmp_path, extra_excludes=("Util.swift",))
    rels = [p.relative_to(tmp_path).as_posix() for p in inv.files]
    assert rels == ["App/Main.swift", "Vendor/V.swift"]


def test_oversize_files_skipped_and_counted(tmp_path):
    big = tmp_path / "Big.swift"
    big.write_text("// padding\n" + "x" * MAX_FILE_BYTES)
    inv = enumerate_sources(tmp_path)
    assert inv.files == () and inv.oversize_skipped == 1
    assert inv.unreadable_skipped == 0


def test_unreadable_file_skipped_and_counted(tmp_path):
    # A mode-000 file stats fine (parent dirs are searchable) but fails
    # open-for-read: it must be counted in unreadable_skipped, never silent.
    locked = tmp_path / "Locked.swift"
    locked.write_text("class C {}\n")
    locked.chmod(0)
    try:
        with locked.open("rb"):
            pass
    except OSError:
        pass
    else:
        pytest.skip("mode-000 file is still readable (running as root?)")
    try:
        inv = enumerate_sources(tmp_path)
        assert inv.files == () and inv.unreadable_skipped == 1
        assert inv.oversize_skipped == 0
    finally:
        locked.chmod(0o644)  # keep tmp_path teardown quiet


def test_source_commit_none_outside_git(tmp_path):
    assert record_source_commit(tmp_path) is None


def test_source_symlink_outside_checkout_is_skipped(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    outside = tmp_path / "Outside.swift"
    outside.write_text("let hidden = 1")
    (root / "Linked.swift").symlink_to(outside)

    inventory = enumerate_sources(root)
    assert inventory.files == ()
    assert inventory.unreadable_skipped == 1


def test_unreadable_directory_is_counted_even_with_readable_source(tmp_path):
    plain = tmp_path / "Plain.swift"
    plain.write_text("let x = 1")
    locked = tmp_path / "Locked"
    locked.mkdir()
    (locked / "Nested.swift").write_text("let y = 2")
    locked.chmod(0)
    try:
        try:
            list(locked.iterdir())
        except PermissionError:
            pass
        else:
            pytest.skip("mode-000 directory is still readable")
        inventory = enumerate_sources(tmp_path)
        assert inventory.files == (plain,)
        assert inventory.unreadable_dirs_skipped == 1
    finally:
        locked.chmod(0o755)


def test_source_commit_in_git_repo(tmp_path):
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "user.email", "t@t"],
        ["git", "config", "user.name", "t"],
    ):
        subprocess.run(cmd, cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "a.swift").write_text("let a = 1\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=tmp_path, check=True, capture_output=True)
    sha = record_source_commit(tmp_path)
    assert sha and len(sha) == 40
