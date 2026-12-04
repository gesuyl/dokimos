from collections import Counter
from pathlib import Path

import pytest

from dokimos.mastg import matrix
from dokimos.mastg.catalog import load_catalog
from dokimos.mastg.matrix import CoverageIntegrityError, build_rows, load_overlay


def _overlay_without(test_id: str, tmp_path: Path) -> matrix.Overlay:
    """tomllib has no dumps — slice the [status.<id>] block out of the TEXT
    (header through the line before the next '[' header) and re-load."""
    src = (Path(matrix.__file__).parent / "coverage.toml").read_text()
    header = f"[status.{test_id}]"
    start = src.index(header)
    end = src.index("\n[", start + len(header))
    dst = tmp_path / "coverage.toml"
    dst.write_text(src[:start] + src[end + 1 :])
    return load_overlay(dst)


def test_agent_refs_flip_a_cell_when_paired_with_overlay_edit(tmp_path, monkeypatch):
    from dokimos.agent import coverage as agent_coverage
    from dokimos.checks.registry import CHECKS

    test_id = "MASTG-TEST-0301"
    monkeypatch.setattr(agent_coverage, "AGENT_AUTOMATED", frozenset({test_id}))
    refs = {**matrix.registry_refs(CHECKS), **agent_coverage.agent_refs()}
    rows = build_rows(load_catalog(), refs, _overlay_without(test_id, tmp_path))
    row = next(r for r in rows if r.test.id == test_id)
    assert row.status == "mapped" and row.covered_by == ("agent",)


def test_flip_without_overlay_edit_raises(monkeypatch):
    from dokimos.agent import coverage as agent_coverage

    test_id = "MASTG-TEST-0301"
    monkeypatch.setattr(agent_coverage, "AGENT_AUTOMATED", frozenset({test_id}))
    with pytest.raises(CoverageIntegrityError, match="REFERENCED"):
        build_rows(load_catalog(), agent_coverage.agent_refs(), load_overlay())


def test_baseline_totals_with_empty_agent_set_match_mapping_and_overlay():
    from dokimos.agent.coverage import agent_refs
    from dokimos.checks.registry import CHECKS

    refs = matrix.registry_refs(CHECKS)
    overlay = load_overlay()
    assert agent_refs() == {}
    rows = build_rows(load_catalog(), refs, overlay)
    counts = Counter(row.status for row in rows)
    assert counts["partial"] == len(refs.keys() & overlay.partials.keys())
    assert counts["mapped"] + counts["partial"] == len(refs)
    assert sum(counts.values()) == 88
