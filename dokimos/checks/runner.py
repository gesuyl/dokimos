"""Run applicable checks and record skips and errors per check."""

from __future__ import annotations

import concurrent.futures
from collections.abc import Sequence

from dokimos.checks.context import CheckContext
from dokimos.checks.registry import Check
from dokimos.report.model import CheckOutcome, CheckStatus, Finding


class CheckSkipped(Exception):
    """A check discovered that it has no usable inputs."""


class CheckIncomplete(Exception):
    """A check found evidence and also encountered unreadable inputs."""

    def __init__(self, reason: str, findings: Sequence[Finding]) -> None:
        super().__init__(reason)
        self.findings = tuple(findings)


def _outcome(
    check: Check,
    status: CheckStatus,
    reason: str | None,
    findings: tuple[Finding, ...] = (),
) -> CheckOutcome:
    return CheckOutcome(
        check.name,
        check.description,
        check.masvs_refs,
        status,
        reason,
        findings,
        mastg_refs=check.mastg_refs,
    )


def _skip(check: Check, missing: frozenset[str]) -> CheckOutcome:
    return _outcome(check, "skipped", f"missing capabilities: {sorted(missing)}")


def run_checks(
    checks: Sequence[Check], ctx: CheckContext, *, timeout: float = 300.0
) -> list[CheckOutcome]:
    outcomes: list[CheckOutcome] = []
    for check in checks:
        missing = check.requires - ctx.capabilities
        if missing:
            outcomes.append(_skip(check, missing))
            continue
        try:
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            try:
                future = executor.submit(check.run, ctx)
                findings = future.result(timeout=timeout)
            finally:
                # Never join a runaway worker: record the outcome and move on.
                executor.shutdown(wait=False, cancel_futures=True)
        except concurrent.futures.TimeoutError:
            # Done (with an exception) means the check body itself raised
            # TimeoutError; not done means the runner deadline elapsed. A
            # future that merely finished in the race after the deadline
            # reads as a runner timeout — the result arrived too late.
            # CANCELLED is also a done state (cancel_futures in the finally
            # above) and .exception() would itself raise CancelledError —
            # guard it or the escape aborts the run from inside the runner.
            body_exc = future.exception() if future.done() and not future.cancelled() else None
            if body_exc is None:
                reason = f"timeout after {timeout}s"
            else:
                reason = f"{type(body_exc).__name__}: {body_exc}"[:300]
            outcomes.append(_outcome(check, "errored", reason))
            continue
        except CheckSkipped as exc:
            outcomes.append(_outcome(check, "skipped", str(exc)))
            continue
        except CheckIncomplete as exc:
            outcomes.append(_outcome(check, "errored", str(exc)[:300], exc.findings))
            continue
        except Exception as exc:  # noqa: BLE001 — policy: errored and continue
            outcomes.append(_outcome(check, "errored", f"{type(exc).__name__}: {exc}"[:300]))
            continue
        outcomes.append(_outcome(check, "ok", None, tuple(findings or [])))
    return outcomes
