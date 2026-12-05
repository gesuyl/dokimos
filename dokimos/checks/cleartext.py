"""Report HTTP requests intercepted during the VM drive."""

from __future__ import annotations

from dokimos.checks.context import CAP_APP, CAP_MITM, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.traffic import EVIDENCE_REL, vm_hosts_by_scheme, write_drive_evidence
from dokimos.report.model import Finding

_NAME = "cleartext-traffic"


def _run(ctx: CheckContext) -> list[Finding]:
    flows = ctx.drive_requests
    hosts = vm_hosts_by_scheme(flows, "http")
    if not hosts:
        return []

    write_drive_evidence(ctx.run, flows)
    return [
        Finding(
            id=f"cleartext-{n}",
            check=_NAME,
            title=f"Cleartext HTTP to {host} observed during VM drive",
            masvs_refs=("MASVS-NETWORK-1",),
            severity="info",
            status="needs-manual-review",
            evidence=(EVIDENCE_REL,),
            notes=(
                f"The proxy observed {count} cleartext HTTP request(s) to {host} during "
                "the VM drive. The capture has no client or process identity. App attribution "
                "requires review."
            )
            + (f" {ctx.drive_note}" if ctx.drive_note else ""),
            preview=f"http host: {host} requests={count}",
            mastg_refs=("MASTG-TEST-0348",),
        )
        for n, (host, count) in enumerate(hosts.items(), start=1)
    ]


CHECK = Check(
    name=_NAME,
    description="Report VM cleartext HTTP requests with app attribution left for review",
    masvs_refs=("MASVS-NETWORK-1",),
    requires=frozenset({CAP_APP, CAP_MITM}),
    run=_run,
    mastg_refs=("MASTG-TEST-0348",),
)
