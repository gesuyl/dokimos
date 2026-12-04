"""Extract the iOS test index from a local OWASP MASTG checkout."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

URL_BASE = "https://github.com/OWASP/mastg/blob/"
_FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)


def parse_frontmatter(text: str) -> dict:
    """Flat YAML frontmatter: `key: scalar` or `key: [a, b]` lines only.

    Titles may contain colons, so split on the FIRST colon. No PyYAML.
    """
    match = _FRONTMATTER.match(text)
    if not match:
        raise ValueError("no YAML frontmatter (--- delimited) at top of file")
    out: dict = {}
    for line in match.group(1).splitlines():
        if not line.strip():
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            out[key.strip()] = [s.strip().strip("'\"") for s in value[1:-1].split(",") if s.strip()]
        else:
            out[key.strip()] = value.strip("'\"")
    return out


def build_catalog(repo_root: Path, source_commit: str, generated_utc: str) -> dict:
    """`source_commit` anchors the CONTENT (which upstream tree); `generated_utc`
    records when the pin was pulled/generated — informational for humans, since
    the pull date is otherwise only implicit in the landing commit."""

    ios = repo_root / "tests-beta" / "ios"
    tests = []
    # Recursive: a duplicate id nested anywhere under ios/ must be SEEN so the
    # duplicate check fires (upstream layout is flat tests-beta/ios/<category>/).
    for md in sorted(ios.glob("**/MASTG-TEST-*.md")):
        fm = parse_frontmatter(md.read_text(encoding="utf-8"))
        tests.append(
            {
                "id": fm["id"],
                "title": fm["title"],
                "category": md.parent.name,
                "type": fm.get("type", []),
                "weakness": fm.get("weakness", ""),
                "profiles": fm.get("profiles", []),
                "url": f"{URL_BASE}{source_commit}/{md.relative_to(repo_root).as_posix()}",
            }
        )
    ids = [t["id"] for t in tests]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise ValueError(f"duplicate MASTG-TEST ids in catalog: {dupes}")
    return {
        "source_commit": source_commit,
        "generated_utc": generated_utc,
        "test_count": len(tests),
        "tests": sorted(tests, key=lambda t: t["id"]),
    }


def _head_commit(repo: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return res.stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="local OWASP/mastg clone")
    parser.add_argument("--out", type=Path, default=Path("dokimos/mastg/catalog.json"))
    parser.add_argument("--source-commit", default=None, help="override the git-derived commit")
    args = parser.parse_args(argv)
    commit = args.source_commit or _head_commit(args.repo)
    generated_utc = datetime.now(UTC).isoformat(timespec="seconds")
    catalog = build_catalog(args.repo, commit, generated_utc)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(catalog, indent=2) + "\n")
    print(f"wrote {args.out}: {catalog['test_count']} tests from {commit} at {generated_utc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
