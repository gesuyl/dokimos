from dokimos.net.store import FlowStore, RuleBook, summarize, unique_flows


def flow(host="api.example.com", path="/v1/x", status=200):
    return {
        "id": f"{host}{path}",
        "ts": 1.0,
        "host": host,
        "path": path,
        "method": "GET",
        "status": status,
        "bytes": 10,
    }


def test_flow_store_query_and_host_filter():
    store = FlowStore()
    store.add(flow())
    store.add(flow(host="other.example.com"))
    assert len(store.query()) == 2
    assert len(store.query(host="api.example.com")) == 1


def test_capture_window_labels_only_flows_inside():
    store = FlowStore()
    token = store.capture_start("login")
    store.add(flow(path="/a"))
    inside = store.capture_stop(token)
    store.add(flow(path="/b"))
    assert [f["path"] for f in inside] == ["/a"]
    assert all(f.get("capture") == "login" for f in inside)


def test_unique_flows_prefers_responses_and_keeps_first_observation_order():
    pending = {**flow(status=None), "id": "first"}
    failed = {**pending, "id": "failed"}
    response = {**pending, "status": 204, "bytes": 0}
    another = {**response, "id": "another"}
    rows = [pending, failed, response, pending, response, another]

    store = FlowStore()
    token = store.capture_start("report")
    for row in rows:
        store.add(row)

    assert store.query() == rows
    assert store.capture_stop(token) == [{**row, "capture": "report"} for row in rows]
    assert unique_flows(rows) == [response, failed, another]


def test_unique_flows_keeps_rows_with_no_string_id():
    missing = {key: value for key, value in flow().items() if key != "id"}
    unknown_ids = [missing, {**missing, "id": ""}, {**missing, "id": None}, {**missing, "id": 1}]

    assert unique_flows(unknown_ids * 2) == unknown_ids * 2


def test_unique_flows_preserves_reused_legacy_memory_ids():
    request = {**flow(status=None), "id": "1066aab00"}
    first = {**request, "status": 200}
    other_path = {**request, "path": "/v1/y"}
    second = {**request, "status": 404}

    assert unique_flows([request, other_path, first, request, second]) == [
        first,
        other_path,
        second,
    ]


def test_unique_flows_retains_unanswered_request_before_legacy_id_reuse():
    failed = {**flow(status=None), "id": "1066aab00"}
    request = {**failed, "ts": 2.0}
    response = {**request, "status": 200, "ts": 3.0}

    assert unique_flows([failed, request, response]) == [failed, response]


def test_rulebook_once_rules_fire_once():
    rules = RuleBook()
    rule = rules.add_mock("*attest*", status=200, body='{"ok":true}', once=True)
    assert rules.match("https://attest.apple.com/v1") is not None
    assert rules.match("https://attest.apple.com/v1") is None  # consumed
    assert rules.remove(rule.id) is True and rules.remove(rule.id) is False


def test_summarize_includes_scheme():
    class Req:
        host, path, method, scheme, pretty_url = "h", "/p", "GET", "https", "https://h/p"

    class Resp:
        status_code, content = 502, b""

    class Flow:
        id = "d747602f-d5d0-41a6-a469-8a6215611b88"
        request, response = Req(), Resp()

    summary = summarize(Flow())
    assert summary["scheme"] == "https"
    assert summary["id"] == Flow.id


def test_summarize_defaults_scheme_to_http_when_absent():
    class Req:
        host, path, method, pretty_url = "h", "/p", "GET", "https://h/p"

    class Flow:
        request, response = Req(), None

    summary = summarize(Flow())
    assert summary["scheme"] == "http" and summary["status"] is None
