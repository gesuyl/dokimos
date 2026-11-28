# tests/checks/test_pinning.py
import dataclasses
import json
from pathlib import Path

import dokimos.checks.pinning as pinning_module
from dokimos.checks.context import CAP_APP, CAP_IPA, CAP_MITM, CheckContext
from dokimos.checks.pinning import CHECK, INFRA_HOSTS, is_app_flow
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.evidence.store import RunStore
from dokimos.net.guest_proxy import CANARY_HOST

APP_HOST = "fixture.dokimos.test"
EVIDENCE_REL = Path("evidence/network/drive-flows.json")

BYPASS_PROBE_SENTENCE = (
    "Run the bypass probe (TrustBypassDriver): refusal plus bypass-confirmed "
    "traffic is the `pinned` evidence bar."
)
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


def test_is_app_flow_excludes_infra_hosts_and_suffixes():
    assert is_app_flow(flow(APP_HOST, "https"), INFRA_HOSTS)
    assert not is_app_flow(flow(CANARY_HOST, "http"), INFRA_HOSTS)
    assert not is_app_flow(flow(f"nat.{CANARY_HOST}", "http"), INFRA_HOSTS)
    assert not is_app_flow(flow("127.0.0.1", "http"), INFRA_HOSTS)
    assert not is_app_flow(flow("localhost", "http"), INFRA_HOSTS)


def test_app_https_flows_confirm_one_finding_listing_distinct_hosts(tmp_path):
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
        "confirmed",
        "medium",
    )
    assert f.masvs_refs == ("MASVS-NETWORK-2",)
    assert "no certificate pinning observed" in f.title.lower()
    assert APP_HOST in f.title and "api.secure.example" in f.title
    assert CANARY_HOST not in f.title
    assert f.evidence == (EVIDENCE_REL,)
    assert json.loads(_evidence_file(ctx).read_text()) == flows


def test_http_only_app_flows_need_manual_review_evidence_kept(tmp_path):
    ctx = _ctx(tmp_path, [flow("api.example.com", "http")])
    findings = CHECK.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.status, f.severity) == ("pinning-https", "needs-manual-review", "info")
    assert f.title == "No interceptable HTTPS observed — CA trust or pinning unproven"
    assert f.masvs_refs == ("MASVS-NETWORK-2",)
    assert "api.example.com" in f.notes
    assert _evidence_file(ctx).exists()


def test_no_interceptable_diagnosis_points_at_the_bypass_probe(tmp_path):
    """The unproven posture names its confirmation route: the bypass probe's
    refusal + bypass-confirmed traffic is the `pinned` evidence bar."""
    ctx = _ctx(tmp_path, [flow("api.example.com", "http")])
    f = CHECK.run(ctx)[0]
    assert f.id == "pinning-https"
    assert BYPASS_PROBE_SENTENCE in f.notes


def test_module_never_claims_no_effective_pinning():
    source = Path(pinning_module.__file__).read_text()
    assert "no effective pinning" not in source


def test_no_app_traffic_variants_need_manual_review_without_evidence(tmp_path):
    for flows in ([], None, [flow(CANARY_HOST, "http")]):
        ctx = _ctx(tmp_path, flows)
        findings = CHECK.run(ctx)
        assert len(findings) == 1
        f = findings[0]
        assert (f.id, f.status, f.severity) == ("pinning-traffic", "needs-manual-review", "info")
        assert "no app traffic" in f.title.lower()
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
