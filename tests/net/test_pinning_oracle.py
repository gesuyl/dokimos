from dokimos.net.pinning_oracle import classify


def _flow(path: str | None = "/api/v2/config", status: int | None = 200) -> dict:
    return {"host": "api.app.test", "method": "GET", "path": path, "status": status}


def test_control_present_app_without_present_is_unpinned():
    assert classify([_flow()], [_flow(status=None)], []) == "unpinned"


def test_control_present_app_without_empty_app_with_present_is_pinned():
    assert classify([_flow()], [], [_flow()]) == "pinned"


def test_control_present_both_app_arms_empty_is_indeterminate():
    """Neither app window produced traffic — bypass not engaged or the app
    made no requests; needs-manual-review, never clean."""
    assert classify([_flow()], [], []) == "indeterminate"


def test_control_absent_is_broken_path_even_with_app_flows():
    assert classify([], [_flow()], [_flow()]) == "broken-path"


# --- arm precedence ---


def test_unpinned_wins_regardless_of_app_with():
    """app_without present already proves trust without the bypass; the
    app_with arm is irrelevant in that case."""
    assert classify([_flow()], [_flow()], [_flow()]) == "unpinned"


# --- presence edges: presence is a decrypted path, never "any row" ---


def test_all_arms_empty_is_broken_path():
    assert classify([], [], []) == "broken-path"


def test_control_with_only_pathless_rows_is_broken_path():
    """Rows exist but none decrypted — same verdict as no rows at all: the
    interception path itself is broken and nothing here may report clean."""
    assert classify([_flow(path=None)], [], []) == "broken-path"


def test_empty_path_string_counts_absent():
    assert classify([_flow(path="")], [], []) == "broken-path"


def test_missing_path_key_counts_absent():
    assert classify([{"host": "api.app.test", "method": "GET"}], [], []) == "broken-path"


def test_doubled_request_response_pair_is_present():
    """The store records a completed flow twice (request row `status: None`
    plus response row) — presence must read the pair, not one row."""
    rows = [_flow(status=None), _flow(status=200)]
    assert classify(rows, [], []) == "indeterminate"
