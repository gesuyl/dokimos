# tests/mastg/test_gen_catalog.py
from pathlib import Path

import pytest

from scripts.gen_mastg_catalog import build_catalog, parse_frontmatter

REAL_FRONTMATTER = """---
platform: ios
title: Sensitive Data Not Marked For Backup Exclusion
id: MASTG-TEST-0215
type: [static, code]
weakness: MASWE-0006
best-practices: [MASTG-BEST-0023]
profiles: [L1, L2, P]
knowledge: [MASTG-KNOW-0102]
---
body prose never copied"""
# CC-BY-SA license rule: we keep the FACTS above only; the prose line exists
# only to prove the parser ignores everything after the closing delimiter.


def test_parse_frontmatter_handles_titles_with_colons_and_lists():
    fm = parse_frontmatter(REAL_FRONTMATTER)
    assert fm["id"] == "MASTG-TEST-0215"
    assert fm["title"] == "Sensitive Data Not Marked For Backup Exclusion"
    assert fm["type"] == ["static", "code"]
    assert fm["weakness"] == "MASWE-0006"
    assert fm["profiles"] == ["L1", "L2", "P"]


def test_parse_frontmatter_rejects_missing_delimiter():
    with pytest.raises(ValueError, match="frontmatter"):
        parse_frontmatter("no delimiters here")


def _write_repo(root: Path) -> Path:
    ios = root / "tests-beta" / "ios"
    one = ios / "MASVS-STORAGE"
    other = ios / "MASVS-NETWORK"
    one.mkdir(parents=True)
    other.mkdir(parents=True)
    (one / "MASTG-TEST-0215.md").write_text(REAL_FRONTMATTER)
    (one / "MASTG-TEST-0296.md").write_text(
        "---\nplatform: ios\ntitle: Sensitive Data Exposure in Logs: A Title With Colons\n"
        "id: MASTG-TEST-0296\ntype: [dynamic, logs]\nweakness: MASWE-0025\n"
        "profiles: [L2]\n---\nprose"
    )
    (other / "MASTG-TEST-0348.md").write_text(
        "---\nplatform: ios\ntitle: Insecure TLS Protocols in Network Traffic\n"
        "id: MASTG-TEST-0348\ntype: [dynamic, network]\nweakness: MASWE-0036\n"
        "profiles: [L1, L2]\n---\nprose"
    )
    # Non-test markdown in the tree must be ignored by the glob.
    (ios / "README.md").write_text("not a test")
    return root


def test_build_catalog_extracts_fields_and_revision_pinned_urls(tmp_path):
    repo = _write_repo(tmp_path / "mastg")
    cat = build_catalog(
        repo, source_commit="deadbeefcafe", generated_utc="2026-09-01T00:00:00+00:00"
    )
    assert cat["source_commit"] == "deadbeefcafe"
    assert cat["generated_utc"] == "2026-09-01T00:00:00+00:00"
    assert [t["id"] for t in cat["tests"]] == [
        "MASTG-TEST-0215",
        "MASTG-TEST-0296",
        "MASTG-TEST-0348",
    ]
    first = cat["tests"][0]
    assert first["category"] == "MASVS-STORAGE"
    assert first["url"].startswith("https://github.com/OWASP/mastg/blob/deadbeefcafe/")
    assert first["url"].endswith("tests-beta/ios/MASVS-STORAGE/MASTG-TEST-0215.md")
    assert "prose" not in str(first)  # license rule: no MASTG prose leaves the repo


def test_build_catalog_rejects_duplicate_ids(tmp_path):
    repo = tmp_path / "mastg"
    ios = repo / "tests-beta" / "ios" / "MASVS-STORAGE"
    ios.mkdir(parents=True)
    (ios / "MASTG-TEST-0215.md").write_text(REAL_FRONTMATTER)
    (ios / "sub").mkdir()  # same id under a second category dir
    (ios / "sub" / "MASTG-TEST-0215.md").write_text(REAL_FRONTMATTER)
    with pytest.raises(ValueError, match="duplicate"):
        build_catalog(repo, source_commit="x", generated_utc="2026-09-01T00:00:00+00:00")
