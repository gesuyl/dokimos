"""Report observed HTTP traffic from the app during the drive."""

from __future__ import annotations

import json

from dokimos.checks.context import CAP_APP, CAP_MITM, CheckContext
from dokimos.checks.pinning import ARTIFACT, EVIDENCE_REL, app_hosts_by_scheme
from dokimos.checks.registry import Check
from dokimos.report.model import Finding

_NAME = "cleartext-traffic"


def _run(ctx: CheckContext) -> list[Finding]:
    flows = ctx.drive_flows or []
    hosts = app_hosts_by_scheme(flows, "http")
    if not hosts:
        return []

    ctx.run.artifact(ARTIFACT).write_text(json.dumps(flows, indent=2))
    return [
        Finding(
            id=f"cleartext-{n}",
            check=_NAME,
            title=f"Cleartext HTTP traffic to {host}",
            masvs_refs=("MASVS-NETWORK-1",),
            severity="medium",
            status="confirmed",
            evidence=(EVIDENCE_REL,),
            notes=(
                f"{count} http request(s) to {host} crossed the network unencrypted "
                "during the drive — request line, headers, and any body were readable "
                "at the intercepting proxy"
            ),
            preview=f"http host: {host} requests={count}",
            mastg_refs=("MASTG-TEST-0348",),
        )
        for n, (host, count) in enumerate(hosts.items(), start=1)
    ]


CHECK = Check(
    name=_NAME,
    description="Drive-window flow analysis: distinct app hosts contacted over plaintext http",
    masvs_refs=("MASVS-NETWORK-1",),
    requires=frozenset({CAP_APP, CAP_MITM}),
    run=_run,
    mastg_refs=("MASTG-TEST-0348",),
)
