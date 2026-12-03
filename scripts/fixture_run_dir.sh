# Read the single completion path emitted by Dokimos.
fixture_run_dir() {
  local run_dir
  if ! run_dir=$(awk '
    /^run complete: / { sub(/^run complete: /, ""); run_dir = $0; count++ }
    END { if (count != 1 || run_dir == "") exit 1; print run_dir }
  ') || [[ ! -d "$run_dir" ]]; then
    echo "ASSERTION FAILED: could not identify the fixture run directory from Dokimos output" >&2
    return 1
  fi
  printf '%s\n' "${run_dir:A}"
}
