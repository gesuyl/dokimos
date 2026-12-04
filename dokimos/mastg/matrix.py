"""Build and validate the MASTG coverage matrix."""

from __future__ import annotations

import tomllib
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any, Literal

from dokimos.mastg.catalog import MastgCatalog, MastgTest, load_catalog
from dokimos.report.model import CheckOutcome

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
    status: str  # mapped | partial | needs-source | needs-runtime-manual | out-of-scope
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
            "move the caveat for a mapped test to a [partial.<id>] entry"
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
            status = "partial" if test.id in overlay.partials else "mapped"
            rows.append(
                CoverageRow(test, status, tuple(refs[test.id]), overlay.partials.get(test.id, ""))
            )
        else:
            status, reason = overlay.statuses[test.id]
            rows.append(CoverageRow(test, status, (), reason))
    return rows


ExecutionStatus = Literal["ran", "skipped", "errored", "not-run"]


@dataclass(frozen=True)
class CoverageExecution:
    check: str
    status: ExecutionStatus
    reason: str | None


def run_execution(
    rows: Sequence[CoverageRow], outcomes: Sequence[CheckOutcome]
) -> dict[str, list[CoverageExecution]]:
    """Record check execution only for the test IDs declared by each outcome."""
    by_test: dict[str, list[CoverageExecution]] = {}
    for outcome in outcomes:
        status: ExecutionStatus = "ran" if outcome.status == "ok" else outcome.status
        for test_id in set(outcome.mastg_refs):
            by_test.setdefault(test_id, []).append(
                CoverageExecution(outcome.check, status, outcome.reason)
            )

    execution: dict[str, list[CoverageExecution]] = {}
    for row in rows:
        entries = by_test.get(row.test.id, [])
        recorded = {entry.check for entry in entries}
        missing = set(row.covered_by) - recorded
        execution[row.test.id] = sorted(
            entries + [CoverageExecution(check, "not-run", None) for check in missing],
            key=lambda entry: entry.check,
        )
    return execution


def _md_cell(value: str) -> str:
    return (
        escape(" ".join(value.splitlines()), quote=False).replace("\\", "\\\\").replace("|", "\\|")
    )


def render_coverage_md(
    rows: Sequence[CoverageRow],
    catalog: MastgCatalog,
    *,
    execution: Mapping[str, Sequence[CoverageExecution]] | None = None,
) -> str:
    lines = [
        f"Catalog pin: OWASP/mastg `{catalog.source_commit[:12]}` · {catalog.test_count} iOS tests",
        "",
        "Mapping shows configured checks and coverage caveats.",
    ]
    header = "| Test | Title | Mapping | Configured checks | Note |"
    divider = "|---|---|---|---|---|"
    if execution is not None:
        lines.append(
            "Run execution reports check outcomes. MASTG verdicts require separate evidence."
        )
        header += " Run execution |"
        divider += "---|"

    categories = dict.fromkeys(test.category for test in catalog.tests)
    for category in categories:
        cat_rows = [r for r in rows if r.test.category == category]
        lines += ["", f"### {category} ({len(cat_rows)})", "", header, divider]
        for row in sorted(cat_rows, key=lambda r: r.test.id):
            line = (
                f"| [{row.test.id}]({row.test.url}) | {_md_cell(row.test.title)} | {row.status} | "
                f"{_md_cell(', '.join(row.covered_by)) or '—'} | {_md_cell(row.note) or '—'} |"
            )
            if execution is not None:
                entries = [
                    f"{entry.check}: {entry.status}"
                    + (f" ({entry.reason})" if entry.reason else "")
                    for entry in execution[row.test.id]
                ]
                line += f" {_md_cell(', '.join(entries)) or '—'} |"
            lines.append(line)
    totals = Counter(row.status for row in rows)
    lines += ["", "### Totals", ""]
    lines.append(
        " · ".join(f"{k} {v}" for k, v in sorted(totals.items()))
        + f" — total {sum(totals.values())}"
    )
    return "\n".join(lines)


def coverage_from_registry() -> tuple[MastgCatalog, list[CoverageRow]]:
    """Validate the configured coverage index shared by reports, the CLI and MCP."""
    from dokimos.agent.coverage import agent_refs
    from dokimos.checks.registry import CHECKS  # lazy: registry's PEP 562 tuple

    catalog = load_catalog()
    refs = registry_refs(CHECKS)
    for test_id, checks in agent_refs().items():
        refs[test_id] = tuple(sorted(set(refs.get(test_id, ())) | set(checks)))
    return catalog, build_rows(catalog, refs, load_overlay())


def coverage_md_from_registry() -> str:
    catalog, rows = coverage_from_registry()
    return render_coverage_md(rows, catalog)
