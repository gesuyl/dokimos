"""runs/ retention selection + application."""

import os
from pathlib import Path

import pytest

from dokimos.evidence.retention import PINNED_MARKER, RetentionPlan, apply_plan, select_prunable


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
