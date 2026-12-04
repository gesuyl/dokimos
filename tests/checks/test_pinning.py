# tests/checks/test_pinning.py
import dataclasses
import json
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_IPA, CAP_MITM, CheckContext
from dokimos.checks.pinning import CHECK
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.checks.traffic import vm_hosts_by_scheme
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


def test_vm_host_summary_excludes_infrastructure_by_domain_boundary():
    flows = [
        flow(host, "https")
        for host in (
            APP_HOST,
            CANARY_HOST,
            f"nat.{CANARY_HOST.upper()}.",
            f"other-{CANARY_HOST}",
            "127.0.0.1",
            "localhost",
            "::1",
            "",
        )
    ]
    assert vm_hosts_by_scheme(flows, "https") == {APP_HOST: 1, f"other-{CANARY_HOST}": 1}


def test_vm_https_lead_lists_distinct_hosts(tmp_path):
    flows = [
        flow(APP_HOST, "https"),
        flow(APP_HOST, "https"),
        flow("api.secure.example", "https"),
        flow(CANARY_HOST, "http"),
    ]
    ctx = _ctx(tmp_path, flows)
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.check, f.status, f.severity) == (
        "pinning-1",
        "cert-pinning",
        "needs-manual-review",
        "info",
    )
    assert f.masvs_refs == ("MASVS-NETWORK-2",)
    assert "Proxy intercepted HTTPS" in f.title
    assert APP_HOST in f.title and "api.secure.example" in f.title
    assert CANARY_HOST not in f.title
    assert f.evidence == (EVIDENCE_REL,)
    assert json.loads(_evidence_file(ctx).read_text()) == flows


def test_vm_https_with_response_counts_one_request_without_app_attribution(tmp_path):
    request = {**flow("background.example", "https"), "id": "request-a", "status": None}
    response = {**request, "status": 200, "bytes": 12}
    ctx = _ctx(tmp_path, [request, response])

    f = CHECK.run(ctx)[0]
    assert f.status == "needs-manual-review"
    assert f.severity == "info"
    assert "background.example" in f.title
    assert "HTTPS requests during VM drive: 1" in f.preview
    assert json.loads(_evidence_file(ctx).read_text()) == [response]


def test_http_only_vm_flows_need_manual_review_evidence_kept(tmp_path):
    ctx = _ctx(tmp_path, [flow("api.example.com", "http")])
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.status, f.severity) == ("pinning-https", "needs-manual-review", "info")
    assert f.title == "No interceptable HTTPS observed during VM drive"
    assert f.masvs_refs == ("MASVS-NETWORK-2",)
    assert "api.example.com" in f.notes
    assert _evidence_file(ctx).exists()


def test_vm_http_only_leaves_app_tls_unverified(tmp_path):
    ctx = _ctx(tmp_path, [flow("api.example.com", "http")])
    f = CHECK.run(ctx)[0]
    assert f.id == "pinning-https"
    assert "App CA trust and certificate pinning remain unverified" in f.notes


def test_no_vm_traffic_variants_need_manual_review_without_evidence(tmp_path):
    for flows in ([], None, [flow(CANARY_HOST, "http")]):
        ctx = _ctx(tmp_path, flows)
        findings = CHECK.run(ctx)
        assert len(findings) == 1
        f = findings[0]
        assert (f.id, f.status, f.severity) == ("pinning-traffic", "needs-manual-review", "info")
        assert "No requests observed" in f.title
        assert f.evidence == ()
        assert not _evidence_file(ctx).exists()


def test_missing_mitm_capability_skips_via_runner(tmp_path):
    ctx = _ctx(tmp_path, [flow(APP_HOST, "https")])
    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "cert-pinning")
    assert outcome.status == "skipped"
    assert "mitm" in (outcome.reason or "")
    assert not _evidence_file(ctx).exists()
