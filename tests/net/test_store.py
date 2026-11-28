from dokimos.net.store import FlowStore, RuleBook, summarize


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
        request, response = Req(), Resp()

    assert summarize(Flow())["scheme"] == "https"


def test_summarize_defaults_scheme_to_http_when_absent():
    class Req:
        host, path, method, pretty_url = "h", "/p", "GET", "https://h/p"

    class Flow:
        request, response = Req(), None

    summary = summarize(Flow())
    assert summary["scheme"] == "http" and summary["status"] is None
