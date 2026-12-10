#!/bin/zsh
# Keep the host awake while the fixture VM is running.
if [[ -z "$DOKIMOS_CAFFEINATE" ]]; then
  export DOKIMOS_CAFFEINATE=1
  exec caffeinate -is "$0" "$@"
fi
# Run the full assessment on a fixture IPA and verify findings and evidence.
# Usage: ./scripts/check_fixture_vm.sh [fixture.ipa]
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"

REPO_ROOT="${0:A:h:h}"
cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/fixture_run_dir.sh"

IPA="${1:-}"
if [[ -z "$IPA" ]]; then
  echo "== 1. build unsigned fixture =="
  (cd fixtures && ./build-fixture.sh)
  IPA="$REPO_ROOT/fixtures/out/VulnFixture.ipa"
else
  echo "== 1. fixture (provided): $IPA =="
fi
IPA="${IPA:A}"
[[ -f "$IPA" ]] || { echo "fixture ipa not found: $IPA" >&2; exit 1; }

echo "== 2. dokimos run --allow-unsigned (clone + install + drive + checks) =="
# Load the fixture drive profile by running the assessment from fixtures/.
# DOKIMOS_CONTROL=2x runs on the vphone 2.x substrate; DOKIMOS_VM names the
# 2.x machine (reuse when set, else clone/create the golden).
CONTROL="${DOKIMOS_CONTROL:-1x}"
RUN_ARGS=(--allow-unsigned --control "$CONTROL")
[[ -n "${DOKIMOS_VM:-}" ]] && RUN_ARGS+=(--vm "$DOKIMOS_VM")
RUN_OUTPUT=$(cd fixtures && uv run dokimos run "${RUN_ARGS[@]}" "$IPA")
printf '%s\n' "$RUN_OUTPUT"
RUN_DIR=$(cd fixtures && printf '%s\n' "$RUN_OUTPUT" | fixture_run_dir)

echo "== 3. assertions on $RUN_DIR =="
uv run python - "$RUN_DIR" "$IPA" <<'EOF'
import hashlib
import json
import re
import sys
from pathlib import Path

run_dir = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(label: str, ok: bool) -> None:
    print(("PASS  " if ok else "FAIL  ") + label)
    if not ok:
        failures.append(label)


# (a) findings.json exists and parses.
findings_path = run_dir / "findings.json"
if not findings_path.is_file():
    check("findings.json exists", False)
    sys.exit(1)
check("findings.json exists", True)
data = json.loads(findings_path.read_text())
checks = {c["check"]: c for c in data["checks"]}

# Check the planted issues and the scope of proxy evidence.
CONFIRM_SEVERITY = {"medium", "high", "critical"}
PLANTED = ("hardcoded-secrets", "storage-plaintext", "keychain-protection", "cert-pinning")
planted: dict[str, list[dict]] = {}
for name in PLANTED:
    outcome = checks.get(name)
    check(f"{name}: check present in findings.json", outcome is not None)
    if outcome is None:
        continue
    want_status = (
        "needs-manual-review" if name in {"hardcoded-secrets", "cert-pinning"} else "confirmed"
    )
    want_severity = {"info"} if name == "cert-pinning" else CONFIRM_SEVERITY
    hits = [
        f
        for f in outcome.get("findings", [])
        if f.get("status") == want_status and f.get("severity") in want_severity
    ]
    if name == "cert-pinning":
        hits = [
            f for f in hits
            if f.get("id") == "pinning-1" and "fixture.dokimos.test" in f.get("title", "")
        ]
    planted[name] = hits
    check(f"{name}: >=1 {want_status} finding at severity {', '.join(sorted(want_severity))}", bool(hits))

# (c) every planted-issue finding's evidence files exist under the run dir.
for name, hits in planted.items():
    for finding in hits:
        for rel in finding.get("evidence", []):
            path = (run_dir / rel).resolve()
            inside = path == run_dir or run_dir in path.parents
            check(f"{name}: evidence exists under run dir: {rel}", path.is_file() and inside)

# Compute the expected fingerprint directly from the synthetic fixture source.
src = Path("fixtures/fixture-app/Sources/VulnFixtureApp.swift").read_text()
keys = set(re.findall(r"DOKIMOS_FX_API_[0-9a-f]+", src))
check("fixture source yields exactly one planted key", len(keys) == 1)
if keys:
    expected = hashlib.sha256(keys.pop().encode()).hexdigest()[:12]
    secrets_hits = planted.get("hardcoded-secrets", [])
    check(
        f"hardcoded-secrets: fingerprint {expected} of the planted key "
        "is in a needs-manual-review finding's notes",
        any(expected in f.get("notes", "") for f in secrets_hits),
    )
    hits_json = run_dir / "evidence/secrets/hits.json"
    if hits_json.is_file():
        rows = json.loads(hits_json.read_text())
        check(
            "hardcoded-secrets: fingerprint present in evidence/secrets/hits.json",
            any(r.get("fingerprint") == expected for r in rows),
        )
    else:
        check("hardcoded-secrets: evidence/secrets/hits.json exists", False)

# (e) report.md carries the three required sections.
report_path = run_dir / "report.md"
if not report_path.is_file():
    check("report.md exists", False)
else:
    report = report_path.read_text()
    for section in ("## Environment", "## Findings", "## Known limitations"):
        check(f"report.md contains '{section}'", section in report)

if failures:
    print("\nASSERTION(S) FAILED:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)
print("all assertions passed")
EOF

echo "VM FIXTURE CHECK PASSED — $RUN_DIR"
