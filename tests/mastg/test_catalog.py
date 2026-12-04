# tests/mastg/test_catalog.py
import json
import re
from datetime import datetime
from pathlib import Path

from dokimos.mastg.catalog import PINNED_TEST_COUNT, load_catalog

_ID = re.compile(r"^MASTG-TEST-\d{4}$")


def test_committed_catalog_loads_and_count_is_pinned():
    cat = load_catalog()
    assert cat.test_count == PINNED_TEST_COUNT, (
        "catalog.json test count changed — regeneration is an owner decision; "
        "update PINNED_TEST_COUNT deliberately (and say so in the commit) or investigate"
    )
    assert re.fullmatch(r"[0-9a-f]{40}", cat.source_commit), cat.source_commit


def test_committed_catalog_records_its_generation_date():
    # load_catalog models content fields only; generated_utc is the human-facing
    # pull-date stamp — read the raw pin and prove it parses as ISO-8601.
    raw = json.loads((Path("dokimos/mastg/catalog.json")).read_text(encoding="utf-8"))
    stamp = datetime.fromisoformat(raw["generated_utc"])  # raises if absent/malformed
    assert stamp.year >= 2026


def test_committed_catalog_entries_are_wellformed():
    cat = load_catalog()
    ids = [t.id for t in cat.tests]
    assert len(set(ids)) == len(ids), "duplicate test ids in catalog"
    for t in cat.tests:
        assert _ID.match(t.id), t.id
        assert t.title and t.url.startswith(
            f"https://github.com/OWASP/mastg/blob/{cat.source_commit}/"
        )
        assert t.category.startswith("MASVS-"), t.category
        assert t.type and all(isinstance(x, str) for x in t.type)
        assert isinstance(t.profiles, tuple)


def test_by_id_index():
    cat = load_catalog()
    idx = cat.by_id()
    assert idx["MASTG-TEST-0215"].title == "Sensitive Data Not Marked For Backup Exclusion"
