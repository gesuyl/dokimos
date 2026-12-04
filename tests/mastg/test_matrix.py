# tests/mastg/test_matrix.py
import pytest

from dokimos.mastg.catalog import MastgCatalog, MastgTest
from dokimos.mastg.matrix import (
    CoverageIntegrityError,
    Overlay,
    build_rows,
    load_overlay,
    registry_refs,
    render_coverage_md,
)


def _catalog() -> MastgCatalog:
    def t(tid: str, cat: str) -> MastgTest:
        return MastgTest(
            tid,
            f"title {tid}",
            cat,
            ("static", "code"),
            "MASWE-0001",
            ("L1",),
            f"https://example/{tid}",
        )

    return MastgCatalog(
        "a" * 40,
        (
            t("MASTG-TEST-0001", "MASVS-STORAGE"),
            t("MASTG-TEST-0002", "MASVS-STORAGE"),
            t("MASTG-TEST-0003", "MASVS-NETWORK"),
        ),
    )


def _overlay() -> Overlay:
    return Overlay(
        statuses={
            "MASTG-TEST-0002": ("needs-source", "code review pending"),
            "MASTG-TEST-0003": ("needs-runtime-manual", "runtime probing pending"),
        },
        partials={"MASTG-TEST-0001": "static part only"},
    )


def test_registry_ref_yields_partial_row_with_caveat():
    rows = build_rows(_catalog(), {"MASTG-TEST-0001": ("plist-audit",)}, _overlay())
    by_id = {r.test.id: r for r in rows}
    assert by_id["MASTG-TEST-0001"].status == "partial"
    assert by_id["MASTG-TEST-0001"].covered_by == ("plist-audit",)
    assert by_id["MASTG-TEST-0001"].note == "static part only"
    assert by_id["MASTG-TEST-0002"].status == "needs-source"
    assert by_id["MASTG-TEST-0003"].status == "needs-runtime-manual"
    assert len(rows) == 3  # every catalog test exactly once


def test_registry_ref_without_caveat_is_mapped():
    overlay = Overlay(statuses=_overlay().statuses, partials={})
    rows = build_rows(_catalog(), {"MASTG-TEST-0001": ("plist-audit",)}, overlay)

    assert rows[0].status == "mapped"
    assert rows[0].note == ""


def test_unknown_registry_ref_raises():
    with pytest.raises(CoverageIntegrityError, match="MASTG-TEST-9999"):
        build_rows(_catalog(), {"MASTG-TEST-9999": ("x",)}, _overlay())


def test_unknown_overlay_entry_raises():
    bad = Overlay(statuses={"MASTG-TEST-9999": ("needs-source", "x")}, partials={})
    with pytest.raises(CoverageIntegrityError, match="MASTG-TEST-9999"):
        build_rows(_catalog(), {}, bad)


def test_overlay_status_on_referenced_test_raises():
    overlay = Overlay(statuses={"MASTG-TEST-0001": ("needs-source", "x")}, partials={})
    with pytest.raises(CoverageIntegrityError, match="partial"):
        build_rows(_catalog(), {"MASTG-TEST-0001": ("x",)}, overlay)


def test_uncovered_test_without_overlay_status_raises():
    overlay = Overlay(statuses={"MASTG-TEST-0002": ("needs-source", "x")}, partials={})
    with pytest.raises(CoverageIntegrityError, match="MASTG-TEST-0003"):
        build_rows(_catalog(), {"MASTG-TEST-0001": ("x",)}, overlay)


def test_render_groups_by_category_and_totals_reconcile():
    rows = build_rows(_catalog(), {"MASTG-TEST-0001": ("plist-audit",)}, _overlay())
    md = render_coverage_md(rows, _catalog())
    assert "### MASVS-STORAGE (2)" in md and "### MASVS-NETWORK (1)" in md
    assert "| [MASTG-TEST-0001]" in md and "plist-audit" in md
    assert "partial 1" in md and "needs-source 1" in md
    assert "needs-runtime-manual 1" in md and "total 3" in md
    assert "| Mapping |" in md
    assert "| Run execution |" not in md
    # rows render in test-id order inside a category
    assert md.index("MASTG-TEST-0001") < md.index("MASTG-TEST-0002")


def test_registry_refs_inverts_checks():
    from dokimos.checks.registry import Check

    a = Check(
        name="b-check",
        description="",
        masvs_refs=(),
        requires=frozenset(),
        run=lambda ctx: [],
        mastg_refs=("MASTG-TEST-0001",),
    )
    b = Check(
        name="a-check",
        description="",
        masvs_refs=(),
        requires=frozenset(),
        run=lambda ctx: [],
        mastg_refs=("MASTG-TEST-0001", "MASTG-TEST-0002"),
    )
    assert registry_refs([a, b]) == {
        "MASTG-TEST-0001": ("a-check", "b-check"),
        "MASTG-TEST-0002": ("a-check",),
    }


def test_committed_overlay_and_registry_build_cleanly():
    """The real trio (catalog + overlay + CHECKS) must always be coherent —
    this is the CI guard that makes a forgotten overlay edit loud."""
    from dokimos.checks.registry import CHECKS
    from dokimos.mastg.catalog import load_catalog

    catalog = load_catalog()
    rows = build_rows(catalog, registry_refs(CHECKS), load_overlay())
    assert len(rows) == catalog.test_count
    md = render_coverage_md(rows, catalog)
    assert f"total {catalog.test_count}" in md
