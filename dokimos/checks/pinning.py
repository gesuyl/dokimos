"""Assess TLS interception from the app’s captured HTTPS flows."""

from __future__ import annotations

import json
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_MITM, CheckContext
from dokimos.checks.registry import Check
from dokimos.net.guest_proxy import CANARY_HOST
from dokimos.report.model import Finding

INFRA_HOSTS = {CANARY_HOST, "127.0.0.1", "localhost"}

# Shared with cleartext: both checks analyze the SAME capture window and
# write the SAME evidence artifact (idempotent double write).
_NAME = "cert-pinning"
EVIDENCE_REL = Path("evidence/network/drive-flows.json")
ARTIFACT = "network/drive-flows.json"


def is_app_flow(flow: dict, infra: set[str]) -> bool:
    """True when the flow's host is the app's: not equal to AND not ending
    with any infra entry (suffix match drops infra subdomains and the run's
    NAT-side addressing). A hostless flow is not app traffic."""
    host = flow.get("host")
    if not isinstance(host, str):
        return False
    return not any(host == entry or host.endswith(entry) for entry in infra)


def app_hosts_by_scheme(flows: list[dict], scheme: str) -> dict[str, int]:
    """Distinct app hosts using `scheme` (first-seen order) → request count."""
    hosts: dict[str, int] = {}
    for flow in flows:
        host = flow.get("host")
        if (
            flow.get("scheme") == scheme
            and isinstance(host, str)
            and is_app_flow(flow, INFRA_HOSTS)
        ):
            hosts[host] = hosts.get(host, 0) + 1
    return hosts


def _run(ctx: CheckContext) -> list[Finding]:
    flows = ctx.drive_flows or []
    https_hosts = app_hosts_by_scheme(flows, "https")
    http_hosts = app_hosts_by_scheme(flows, "http")

    if https_hosts:
        ctx.run.artifact(ARTIFACT).write_text(json.dumps(flows, indent=2))
        hosts = ", ".join(https_hosts)
        total = sum(https_hosts.values())
        return [
            Finding(
                id="pinning-1",
                check=_NAME,
                title=f"No certificate pinning observed on {hosts}",
                masvs_refs=("MASVS-NETWORK-2",),
                severity="medium",
                status="confirmed",
                evidence=(EVIDENCE_REL,),
                notes=(
                    f"{total} https request(s) to {hosts} cleared the mitmproxy request "
                    "hook during the drive — each flow record exists only after the "
                    "client completed TLS with the intercepting CA, so no certificate "
                    "pinning blocked the proxy for these hosts"
                ),
                preview=f"https app flows: {total} across {len(https_hosts)} host(s)",
                mastg_refs=("MASTG-TEST-0385",),
            )
        ]

    if http_hosts:
        ctx.run.artifact(ARTIFACT).write_text(json.dumps(flows, indent=2))
        return [
            Finding(
                id="pinning-https",
                check=_NAME,
                title="No interceptable HTTPS observed — CA trust or pinning unproven",
                masvs_refs=("MASVS-NETWORK-2",),
                severity="info",
                status="needs-manual-review",
                evidence=(EVIDENCE_REL,),
                notes=(
                    f"the drive window holds app http flows only (hosts: "
                    f"{', '.join(http_hosts)}) — no https request reached the proxy's "
                    "request hook, so custom-CA trust and pinning remain unproven; "
                    "this is not a clean result. "
                    "Run the bypass probe (TrustBypassDriver): refusal plus "
                    "bypass-confirmed traffic is the `pinned` evidence bar."
                ),
                preview=f"http-only app hosts: {len(http_hosts)}",
                mastg_refs=("MASTG-TEST-0385",),
            )
        ]

    return [
        Finding(
            id="pinning-traffic",
            check=_NAME,
            title="Drive captured no app traffic",
            masvs_refs=("MASVS-NETWORK-2",),
            severity="info",
            status="needs-manual-review",
            evidence=(),
            notes=(
                "drive_flows is empty or infrastructure-only — no app request was "
                "observed, so TLS behavior (CA trust or pinning) was not exercised; "
                "retry the drive or inspect the app's network usage manually"
            ),
            preview="",
            mastg_refs=("MASTG-TEST-0385",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Drive-window flow analysis: app https flows through mitm prove no pinning",
    masvs_refs=("MASVS-NETWORK-2",),
    requires=frozenset({CAP_APP, CAP_MITM}),
    run=_run,
    mastg_refs=("MASTG-TEST-0385",),
)
