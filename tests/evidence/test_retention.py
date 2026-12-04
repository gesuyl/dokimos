"""runs/ retention selection + application."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from dokimos.evidence import retention
from dokimos.evidence.retention import (
    PINNED_MARKER,
    RetentionPlan,
    apply_plan,
    prune_runs,
    select_prunable,
)
from dokimos.evidence.store import RunStore, RunStoreBusy


def _run(base: Path, name: str, mtime: float, pinned: str | None = None) -> Path:
    d = base / name
    d.mkdir(parents=True)
    os.utime(d, (mtime, mtime))
    if pinned is not None:
        (d / PINNED_MARKER).write_text(pinned)
    return d


def test_keep_bound_keeps_newest(tmp_path):
    _run(tmp_path, "assess-a", 100.0)
    _run(tmp_path, "assess-b", 300.0)
    _run(tmp_path, "assess-c", 200.0)
    plan = select_prunable(tmp_path, keep=1)
    assert [p.name for p in plan.to_delete] == ["assess-a", "assess-c"]  # oldest die
    assert [p.name for p in plan.kept] == ["assess-b"]


def test_pinned_survive_and_do_not_count_against_keep(tmp_path):
    _run(tmp_path, "assess-old-pinned", 100.0, pinned="synthetic regression record")
    _run(tmp_path, "assess-mid", 200.0)
    _run(tmp_path, "assess-new", 300.0)
    plan = select_prunable(tmp_path, keep=1)
    assert [p.name for p in plan.pinned] == ["assess-old-pinned"]
    assert [p.name for p in plan.kept] == ["assess-new"]
    assert [p.name for p in plan.to_delete] == ["assess-mid"]


def test_non_assess_entries_untouched(tmp_path):
    _run(tmp_path, "assess-x", 100.0)
    _run(tmp_path, "_env", 50.0)
    (tmp_path / "notes.txt").write_text("stray")
    plan = select_prunable(tmp_path, keep=0)
    assert [p.name for p in plan.to_delete] == ["assess-x"]


def test_missing_base_is_empty_plan(tmp_path):
    plan = select_prunable(tmp_path / "nope", keep=5)
    assert plan == RetentionPlan([], [], [])


def test_negative_keep_raises(tmp_path):
    with pytest.raises(ValueError, match="keep"):
        select_prunable(tmp_path, keep=-1)


def test_apply_plan_dry_run_and_real(tmp_path):
    doomed = _run(tmp_path, "assess-doomed", 100.0)
    survivor = _run(tmp_path, "assess-live", 200.0)
    plan = select_prunable(tmp_path, keep=1)
    assert apply_plan(plan, dry_run=True) == [doomed] and doomed.exists()
    assert apply_plan(plan, dry_run=False) == [doomed]
    assert not doomed.exists() and survivor.exists()


def test_retention_rechecks_pins_before_deleting(tmp_path):
    pinned = _run(tmp_path, "assess-pin-later", 100.0)
    doomed = _run(tmp_path, "assess-doomed", 200.0)
    plan = select_prunable(tmp_path, keep=0)
    (pinned / PINNED_MARKER).touch()
    assert apply_plan(plan, dry_run=False) == [doomed]
    assert pinned.is_dir() and not doomed.exists()


def test_pruning_selects_the_newest_run_under_the_exclusive_lock(tmp_path, monkeypatch):
    oldest = _run(tmp_path, "assess-old", 100.0)
    newest = _run(tmp_path, "assess-new", 200.0)
    store = RunStore(tmp_path)

    def select_under_lock(base, *, keep):
        with pytest.raises(RunStoreBusy), store.pruning():
            pytest.fail("another process could lock the store during selection")
        return select_prunable(base, keep=keep)

    monkeypatch.setattr(retention, "select_prunable", select_under_lock)
    plan, removed = prune_runs(tmp_path, keep=1, dry_run=False)
    assert plan.kept == [newest]
    assert removed == [oldest]


def test_retention_waits_for_nested_activity(tmp_path):
    store = RunStore(tmp_path)
    with store.activity():
        with store.activity():
            active = store.create("active")
        plan = select_prunable(tmp_path, keep=0)
        with pytest.raises(RunStoreBusy):
            apply_plan(plan, dry_run=False)
        assert apply_plan(plan, dry_run=True) == [active.root]
        assert active.root.is_dir()
    assert apply_plan(plan, dry_run=False) == [active.root]


def test_retention_observes_activity_in_another_process(tmp_path):
    store = RunStore(tmp_path)
    child_prune = """
import sys
from pathlib import Path
from dokimos.evidence.retention import apply_plan, select_prunable
from dokimos.evidence.store import RunStoreBusy

try:
    apply_plan(select_prunable(Path(sys.argv[1]), keep=0), dry_run=False)
except RunStoreBusy as exc:
    raise SystemExit(str(exc)) from exc
"""
    with store.activity():
        active = store.create("active")
        result = subprocess.run(
            [sys.executable, "-c", child_prune, str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 1
        assert "Run storage is busy" in result.stderr
        assert active.root.is_dir()
