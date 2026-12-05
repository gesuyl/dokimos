"""Report HTTPS intercepted during the VM drive."""

from __future__ import annotations

from dokimos.checks.context import CAP_APP, CAP_MITM, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.traffic import EVIDENCE_REL, vm_hosts_by_scheme, write_drive_evidence
from dokimos.report.model import Finding

_NAME = "cert-pinning"


def _run(ctx: CheckContext) -> list[Finding]:
    flows = ctx.drive_requests
    https_hosts = vm_hosts_by_scheme(flows, "https")
    http_hosts = vm_hosts_by_scheme(flows, "http")
    has_observations = bool(https_hosts or http_hosts)
    if has_observations:
        write_drive_evidence(ctx.run, flows)

    if https_hosts:
        hosts = ", ".join(https_hosts)
        total = sum(https_hosts.values())
        finding_id = "pinning-1"
        title = f"Proxy intercepted HTTPS on {hosts} during VM drive"
        notes = (
            f"The proxy observed {total} HTTPS request(s) to {hosts} during the VM drive. "
            "The capture has no client or process identity. App certificate pinning "
            "remains unverified."
        )
        preview = f"HTTPS requests during VM drive: {total} across {len(https_hosts)} host(s)"
    elif http_hosts:
        hosts = ", ".join(http_hosts)
        finding_id = "pinning-https"
        title = "No interceptable HTTPS observed during VM drive"
        notes = (
            f"The proxy observed HTTP requests to {hosts} during the VM drive. "
            "App CA trust and certificate pinning remain unverified."
        )
        preview = f"HTTP-only hosts during VM drive: {len(http_hosts)}"
    else:
        finding_id = "pinning-traffic"
        title = "No requests observed beyond proxy infrastructure during VM drive"
        notes = (
            "The drive window was empty or contained only proxy infrastructure traffic. "
            "App CA trust and certificate pinning remain unverified."
        )
        preview = ""

    if ctx.drive_note:
        notes = f"{notes} {ctx.drive_note}"

    return [
        Finding(
            id=finding_id,
            check=_NAME,
            title=title,
            masvs_refs=("MASVS-NETWORK-2",),
            severity="info",
            status="needs-manual-review",
            evidence=(EVIDENCE_REL,) if has_observations else (),
            notes=notes,
            preview=preview,
            mastg_refs=("MASTG-TEST-0385",),
        )
    ]


CHECK = Check(
    name=_NAME,
    description="Report intercepted VM HTTPS and leave app certificate pinning for review",
    masvs_refs=("MASVS-NETWORK-2",),
    requires=frozenset({CAP_APP, CAP_MITM}),
    run=_run,
    mastg_refs=("MASTG-TEST-0385",),
)
