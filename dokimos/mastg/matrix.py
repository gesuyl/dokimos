"""Build and validate the MASTG coverage matrix."""

from __future__ import annotations

import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from dokimos.mastg.catalog import MastgCatalog, MastgTest, load_catalog

OverlayStatus = Literal["needs-source", "needs-runtime-manual", "out-of-scope"]
_VALID_STATUS = {"needs-source", "needs-runtime-manual", "out-of-scope"}


class CoverageIntegrityError(Exception):
    """Registry/overlay/catalog disagreement — never render around it."""


@dataclass(frozen=True)
class Overlay:
    statuses: dict[str, tuple[str, str]]  # id -> (status, reason)
    partials: dict[str, str]  # id -> note, for referenced-but-partly-covered


def load_overlay(path: Path | None = None) -> Overlay:
    path = path or Path(__file__).parent / "coverage.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    statuses: dict[str, tuple[str, str]] = {}
    for test_id, entry in data.get("status", {}).items():
        status = str(entry.get("status", ""))
        if status not in _VALID_STATUS:
            raise CoverageIntegrityError(
                f"{test_id}: overlay status {status!r} not in {sorted(_VALID_STATUS)}"
            )
        statuses[test_id] = (status, str(entry.get("reason", "")))
    partials = {k: str(v.get("note", "")) for k, v in data.get("partial", {}).items()}
    return Overlay(statuses=statuses, partials=partials)


def registry_refs(checks: Iterable[Any]) -> dict[str, tuple[str, ...]]:
    """Invert check.mastg_refs -> {test id: sorted check names}. Typed `Any`
    so this module never imports the registry at module level (cycle-free)."""
    refs: dict[str, list[str]] = {}
    for check in checks:
        for test_id in check.mastg_refs:
            refs.setdefault(test_id, []).append(check.name)
    return {k: tuple(sorted(v)) for k, v in refs.items()}


@dataclass(frozen=True)
class CoverageRow:
    test: MastgTest
    status: str  # automated | needs-source | needs-runtime-manual | out-of-scope
    covered_by: tuple[str, ...]
    note: str


def build_rows(
    catalog: MastgCatalog,
    refs: Mapping[str, Sequence[str]],
    overlay: Overlay,
) -> list[CoverageRow]:
    known = catalog.by_id()
    unknown_refs = sorted(set(refs) - set(known))
    if unknown_refs:
        raise CoverageIntegrityError(
            f"registry mastg_refs name tests absent from the pinned catalog: "
            f"{unknown_refs}. Verify the check references against the catalog "
            "(scripts/gen_mastg_catalog.py)."
        )
    unknown_overlay = sorted((set(overlay.statuses) | set(overlay.partials)) - set(known))
    if unknown_overlay:
        raise CoverageIntegrityError(
            f"coverage.toml names tests absent from the pinned catalog: {unknown_overlay}"
        )
    redundant = sorted(set(overlay.statuses) & set(refs))
    if redundant:
        raise CoverageIntegrityError(
            f"coverage.toml sets a status for registry-REFERENCED test(s) {redundant}; "
            "a referenced test is 'automated' — move the caveat to a [partial.<id>] entry"
        )
    uncovered = sorted(
        t.id for t in catalog.tests if t.id not in refs and t.id not in overlay.statuses
    )
    if uncovered:
        raise CoverageIntegrityError(
            f"no answer for catalog test(s) {uncovered}: add a check mastg_ref or a "
            "[status.<id>] entry in dokimos/mastg/coverage.toml"
        )
    rows = []
    for test in catalog.tests:
        if test.id in refs:
            rows.append(
                CoverageRow(
                    test, "automated", tuple(refs[test.id]), overlay.partials.get(test.id, "")
                )
            )
        else:
            status, reason = overlay.statuses[test.id]
            rows.append(CoverageRow(test, status, (), reason))
    return rows


def render_coverage_md(rows: Sequence[CoverageRow], catalog: MastgCatalog) -> str:
    lines = [
        f"Catalog pin: OWASP/mastg `{catalog.source_commit[:12]}` · {catalog.test_count} iOS tests"
    ]
    totals: dict[str, int] = {}
    categories = []
    for test in catalog.tests:  # preserve catalog (id-sorted) category order
        if test.category not in categories:
            categories.append(test.category)
    for category in categories:
        cat_rows = [r for r in rows if r.test.category == category]
        lines += [
            "",
            f"### {category} ({len(cat_rows)})",
            "",
            "| Test | Title | Status | Covered by | Note |",
            "|---|---|---|---|---|",
        ]
        for row in sorted(cat_rows, key=lambda r: r.test.id):
            title = row.test.title.replace("|", "\\|")
            note = (row.note or "").replace("|", "\\|")
            lines.append(
                f"| [{row.test.id}]({row.test.url}) | {title} | {row.status} | "
                f"{', '.join(row.covered_by) or '—'} | {note or '—'} |"
            )
            totals[row.status] = totals.get(row.status, 0) + 1
    lines += ["", "### Totals", ""]
    lines.append(
        " · ".join(f"{k} {v}" for k, v in sorted(totals.items()))
        + f" — total {sum(totals.values())}"
    )
    return "\n".join(lines)


def coverage_md_from_registry() -> str:
    """The single entry point shared by the report section and `dokimos
    coverage`. Raises CoverageIntegrityError on any catalog/registry/overlay
    disagreement — runs abort loudly rather than render a wrong matrix."""
    from dokimos.agent.coverage import agent_refs
    from dokimos.checks.registry import CHECKS  # lazy: registry's PEP 562 tuple

    catalog = load_catalog()
    refs = {**registry_refs(CHECKS), **agent_refs()}
    rows = build_rows(catalog, refs, load_overlay())
    return render_coverage_md(rows, catalog)
