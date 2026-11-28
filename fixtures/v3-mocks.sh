#!/bin/bash
# Register the fixture’s proxy rules. The unresolvable host is left without a mock.
set -euo pipefail

RULES_FILE="$(dirname "$0")/v3-mocks.json"
BASE="http://127.0.0.1:${DOKIMOS_CONTROL_PORT:-8797}"

if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--dry-run" ]; }; then
  echo "usage: v3-mocks.sh [--dry-run]" >&2
  exit 2
fi
DRY_RUN=0
if [ "$#" -eq 1 ]; then
  DRY_RUN=1
fi

# Unit separator (0x1f): a non-whitespace IFS char, so an EMPTY field (the
# leak rule's body) survives read's field splitting instead of collapsing.
US="$(printf '\037')"
# One rule per line: pattern <US> status <US> body <US> content_type
RULES="$(python3 - "$RULES_FILE" <<'PYEOF'
import json
import sys

with open(sys.argv[1]) as f:
    rules = json.load(f)
for rule in rules:
    print("\x1f".join([rule["pattern"], str(rule["status"]), rule["body"], rule["content_type"]]))
PYEOF
)"

echo "$RULES" | while IFS="$US" read -r pattern status body content_type; do
  payload="$(python3 - "$pattern" "$status" "$body" "$content_type" <<'PYEOF'
import json
import sys

print(json.dumps({
    "pattern": sys.argv[1],
    "status": int(sys.argv[2]),
    "body": sys.argv[3],
    "content_type": sys.argv[4],
}))
PYEOF
)"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "POST $BASE/mocks $payload"
    continue
  fi
  # Idempotence: drop any live rule with the same pattern first. (The live
  # list goes in via argv, not a pipe — python3's program already comes from
  # the heredoc on stdin.)
  live="$(curl -fsS "$BASE/mocks")"
  existing="$(python3 - "$pattern" "$live" <<'PYEOF'
import json
import sys

for rule in json.loads(sys.argv[2]):
    if rule["pattern"] == sys.argv[1]:
        print(rule["id"])
PYEOF
)"
  for rule_id in $existing; do
    curl -fsS -X DELETE "$BASE/mocks/$rule_id" > /dev/null
    echo "deleted stale rule $rule_id ($pattern)"
  done
  curl -fsS -X POST -H "Content-Type: application/json" -d "$payload" "$BASE/mocks"
  echo
done
