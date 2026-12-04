# tests/checks/test_cleartext.py
import dataclasses
import json
from pathlib import Path

from dokimos.checks.cleartext import CHECK
from dokimos.checks.context import CAP_APP, CAP_IPA, CAP_MITM, CheckContext
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.evidence.store import RunStore
from dokimos.net.guest_proxy import CANARY_HOST

APP_HOST = "fixture.dokimos.test"
EVIDENCE_REL = Path("evidence/network/drive-flows.json")
_seq = 0


def flow(host: str, scheme: str) -> dict:
    global _seq
    _seq += 1
    return {
        "id": _seq,
        "ts": float(_seq),
        "host": host,
        "path": "/",
        "method": "GET",
        "status": 200,
        "bytes": 2,
        "scheme": scheme,
    }


def _ctx(tmp_path: Path, flows: list[dict] | None) -> CheckContext:
    return CheckContext(
        run=RunStore(base_dir=tmp_path / "runs").create("t"),
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        drive_flows=flows,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_MITM}),
    )


def _evidence_file(ctx: CheckContext) -> Path:
    return ctx.run.evidence / "network" / "drive-flows.json"


def test_http_host_is_reported_as_vm_observation(tmp_path):
    flows = [flow("api.example.com", "http"), flow("api.example.com", "http")]
    ctx = _ctx(tmp_path, flows)
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.check, f.status, f.severity) == (
        "cleartext-1",
        "cleartext-traffic",
        "needs-manual-review",
        "info",
    )
    assert f.masvs_refs == ("MASVS-NETWORK-1",)
    assert "api.example.com" in f.title
    assert "2" in f.notes  # both observed requests are counted
    assert f.evidence == (EVIDENCE_REL,)
    assert json.loads(_evidence_file(ctx).read_text()) == flows


def test_each_distinct_http_host_flagged_once_sequentially(tmp_path):
    flows = [
        flow("a.example", "http"),
        flow("b.example", "http"),
        flow("a.example", "http"),
    ]
    findings = CHECK.run(_ctx(tmp_path, flows))
    assert [f.id for f in findings] == ["cleartext-1", "cleartext-2"]
    assert all(f.status == "needs-manual-review" and f.severity == "info" for f in findings)
    assert sum("a.example" in f.title for f in findings) == 1
    assert sum("b.example" in f.title for f in findings) == 1


def test_vm_http_counts_completed_and_request_only_flows_without_app_attribution(tmp_path):
    request = {**flow("background.example", "http"), "id": "request-a", "status": None}
    response = {**request, "status": 200, "bytes": 12}
    unanswered = {**request, "id": "request-b", "path": "/unanswered"}
    ctx = _ctx(tmp_path, [request, response, unanswered])

    f = CHECK.run(ctx)[0]
    assert f.status == "needs-manual-review"
    assert f.severity == "info"
    assert "VM" in f.title
    assert "requests=2" in f.preview
    assert json.loads(_evidence_file(ctx).read_text()) == [response, unanswered]


def test_vm_https_and_infra_http_yield_no_findings(tmp_path):
    flows = [flow(APP_HOST, "https"), flow(CANARY_HOST, "http")]
    assert CHECK.run(_ctx(tmp_path, flows)) == []
    assert CHECK.run(_ctx(tmp_path, [])) == []
    assert CHECK.run(_ctx(tmp_path, None)) == []


def test_no_findings_leaves_no_evidence_writeout(tmp_path):
    ctx = _ctx(tmp_path, [flow(APP_HOST, "https")])
    assert CHECK.run(ctx) == []
    assert not _evidence_file(ctx).exists()


def test_missing_mitm_capability_skips_via_runner(tmp_path):
    ctx = _ctx(tmp_path, [flow("api.example.com", "http")])
    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "cleartext-traffic")
    assert outcome.status == "skipped"
    assert "mitm" in (outcome.reason or "")
    assert not _evidence_file(ctx).exists()
