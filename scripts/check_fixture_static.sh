#!/bin/zsh
# Build the unsigned iOS fixture and verify static findings and coverage.
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:$PATH"

REPO_ROOT="${0:A:h:h}"
cd "$REPO_ROOT"

echo "== 1. build unsigned fixture =="
(cd fixtures && ./build-fixture.sh)
IPA="$REPO_ROOT/fixtures/out/VulnFixture.ipa"
IPA="${IPA:A}"
[[ -f "$IPA" ]] || { echo "fixture ipa not found: $IPA" >&2; exit 1; }

echo "== 2. dokimos run --static-only (no VM, repo root — no drive profile) =="
NEWEST_BEFORE=$(ls -td runs/assess-* 2>/dev/null | sed -n "1p" || true)
uv run dokimos run --static-only "$IPA"

# Require a new run directory before reading the assessment results.
RUN_DIR=$(ls -td runs/assess-* | sed -n "1p")
if [[ -n "$NEWEST_BEFORE" && "$RUN_DIR" == "$NEWEST_BEFORE" ]]; then
  echo "ASSERTION FAILED: no new runs/assess-* dir was created by the run" >&2
  exit 1
fi

echo "== 3. assertions on $RUN_DIR =="
uv run python - "$RUN_DIR" <<'EOF'
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from dokimos.checks.registry import CHECKS
from dokimos.mastg.catalog import PINNED_TEST_COUNT, load_catalog
from dokimos.mastg.matrix import registry_refs

run_dir = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(label: str, ok: bool) -> None:
    print(("PASS  " if ok else "FAIL  ") + label)
    if not ok:
        failures.append(label)


# findings.json exists and parses.
findings_path = run_dir / "findings.json"
if not findings_path.is_file():
    check("findings.json exists", False)
    sys.exit(1)
check("findings.json exists", True)
data = json.loads(findings_path.read_text())
checks = {c["check"]: c for c in data["checks"]}

# (a) entitlements-audit: unsigned fixture -> null entitlements, no profile,
# no non-system dylibs -> status ok, ZERO findings, inventory evidence written.
ent = checks.get("entitlements-audit")
check("entitlements-audit: present", ent is not None)
check("entitlements-audit: status ok", ent is not None and ent["status"] == "ok")
check("entitlements-audit: zero findings on unsigned fixture",
      ent is not None and ent["findings"] == [])
check("entitlements-audit: evidence exists",
      (run_dir / "evidence/entitlements/inventory.json").is_file())

# (b) api-usage-scan: heuristic leads only — the jailbreak lead names the
# classic Cydia path; a string hit must NEVER surface as confirmed.
api = checks.get("api-usage-scan")
check("api-usage-scan: present", api is not None)
api_findings = api.get("findings", []) if api is not None else []
hits = [f for f in api_findings if f.get("status") == "needs-manual-review"]
check("api-usage-scan: jailbreak lead present",
      any("/Applications/Cydia.app" in f.get("notes", "") for f in hits))
check("api-usage-scan: nothing confirmed",
      not [f for f in api_findings if f.get("status") == "confirmed"])

# Check for the ATS finding and the purpose-string and URL-scheme inventory.
plist = checks.get("plist-audit")
plist_findings = plist.get("findings", []) if plist is not None else []
ats = [f for f in plist_findings
       if f["id"] == "plist-ats-domain-1" and f["status"] == "confirmed"]
check("plist-audit: ATS exception domain confirmed",
      bool(ats) and "cleartext.dokimos.test" in ats[0].get("notes", ""))
inv = [f for f in plist_findings if f["id"] == "plist-inventory"]
check("plist-audit: purpose string + scheme inventoried",
      bool(inv) and "NSPhotoLibraryUsageDescription" in inv[0].get("notes", "")
      and "vulnfixture" in inv[0].get("notes", ""))

# (d) report.md renders the MASTG coverage section, in place: between
# Findings and Skipped/errored, with all eight category tables + Totals.
report_path = run_dir / "report.md"
if not report_path.is_file():
    check("report.md exists", False)
    sys.exit(1)
check("report.md exists", True)
report = report_path.read_text()
check("report.md contains '## MASTG coverage'", "## MASTG coverage" in report)
parts = report.split("## MASTG coverage", 1)
section = parts[1].split("## Skipped / errored checks", 1)[0] if len(parts) == 2 else ""
anchors = ("## Findings", "## MASTG coverage", "## Skipped / errored checks")
pos = [report.find(a) for a in anchors]  # find (not index): absent anchor is -1, not a crash
check("report.md: MASTG coverage sits between Findings and Skipped/errored checks",
      all(p >= 0 for p in pos) and pos[0] < pos[1] < pos[2])

catalog = load_catalog()
categories = sorted({t.category for t in catalog.tests})
check(f"catalog pin holds at {PINNED_TEST_COUNT} tests",
      catalog.test_count == PINNED_TEST_COUNT)
check("report.md: all eight (catalog-count) `### MASVS-` category headings",
      len(re.findall(r"^### MASVS-", section, re.MULTILINE)) == len(categories) == 8
      and all(f"### {cat} (" in section for cat in categories))
check("report.md: coverage section contains '### Totals'", "### Totals" in section)

# Check that report rows and counts match the pinned catalog and registry.
row_ids = [row[1:-1] for row in re.findall(r"\[MASTG-TEST-\d{4}\]", section)]
check("coverage: every catalog test appears exactly once as a table row",
      Counter(row_ids) == Counter(t.id for t in catalog.tests))
heading_counts = {
    cat: int(n)
    for cat, n in re.findall(r"^### (MASVS-[A-Z_]+) \((\d+)\)$", section, re.MULTILINE)
}
catalog_counts = Counter(t.category for t in catalog.tests)
check("coverage: per-category counts match the catalog",
      heading_counts == dict(catalog_counts))
status_counts = Counter(
    re.findall(r"\| (automated|needs-source|needs-runtime-manual|out-of-scope) \|", section)
)
check("coverage: all row statuses are valid",
      sum(status_counts.values()) == catalog.test_count)
check("coverage: automated rows == registry refs == 30",
      status_counts["automated"] == len(registry_refs(CHECKS)) == 30)

# Match the manual-review secrets lead to the fixture key’s fingerprint.
secrets = checks.get("hardcoded-secrets")
check("hardcoded-secrets: check present in findings.json", secrets is not None)
src = Path("fixtures/fixture-app/Sources/VulnFixtureApp.swift").read_text()
keys = set(re.findall(r"DOKIMOS_FX_API_[0-9a-f]+", src))
check("fixture source yields exactly one planted key", len(keys) == 1)
if keys:
    expected = hashlib.sha256(keys.pop().encode()).hexdigest()[:12]
    secrets_hits = [
        f for f in (secrets or {}).get("findings", [])
        if f.get("status") == "needs-manual-review"
    ]
    check(
        f"hardcoded-secrets: fingerprint {expected} of the planted key "
        "is in a needs-manual-review finding's notes",
        any(expected in f.get("notes", "") for f in secrets_hits),
    )
hard = checks.get("binary-hardening")
check("binary-hardening: present", hard is not None)
check("binary-hardening: status ok", hard is not None and hard["status"] == "ok")

# (g) the standalone coverage command shares the same matrix (and its
# integrity gate): exit 0 with a Totals line.
proc = subprocess.run(
    ["uv", "run", "dokimos", "coverage"], capture_output=True, text=True
)
check("dokimos coverage: exit 0", proc.returncode == 0)
check("dokimos coverage: prints '### Totals'", "### Totals" in proc.stdout)

if failures:
    print("\nASSERTION(S) FAILED:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)
print("all assertions passed")
EOF

echo "STATIC FIXTURE CHECK PASSED — $RUN_DIR"
