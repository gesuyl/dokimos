# tests/checks/test_runner.py
import time
from pathlib import Path

from dokimos.checks.context import CAP_IPA, CAP_KEYCHAIN, CAP_MITM, CheckContext
from dokimos.checks.registry import Check
from dokimos.checks.runner import run_checks
from dokimos.evidence.store import RunStore
from dokimos.report.model import Finding


def _ctx(caps: frozenset[str]) -> CheckContext:
    run = RunStore(base_dir=Path("runs")).create("t")
    return CheckContext(
        run=run,
        ipa_path=Path("a.ipa"),
        binary_path=Path("b"),
        plist_path=Path("p"),
        bundle_id="x",
        provenance=None,
        capabilities=caps,
    )


def _check(name: str, requires: frozenset[str], behavior=lambda ctx: []) -> Check:
    return Check(
        name=name,
        description=name,
        masvs_refs=("MASVS-STORAGE-1",),
        requires=requires,
        run=behavior,
    )


def test_missing_capability_is_skipped_with_sorted_reason():
    outcomes = run_checks(
        [_check("d1", frozenset({CAP_IPA, CAP_MITM, CAP_KEYCHAIN}))], _ctx(frozenset({CAP_IPA}))
    )
    assert outcomes[0].status == "skipped"
    assert outcomes[0].reason == "missing capabilities: ['keychain', 'mitm']"
    assert outcomes[0].findings == ()


def test_raising_check_is_errored_and_continues():
    def boom(ctx):
        raise RuntimeError("kaboom")

    outcomes = run_checks(
        [_check("bad", frozenset({CAP_IPA}), boom), _check("good", frozenset({CAP_IPA}))],
        _ctx(frozenset({CAP_IPA})),
    )
    assert outcomes[0].status == "errored" and "RuntimeError" in (outcomes[0].reason or "")
    assert outcomes[1].status == "ok"


def test_timeout_is_errored():
    def slow(ctx):
        time.sleep(5)

    outcomes = run_checks(
        [_check("slow", frozenset({CAP_IPA}), slow)], _ctx(frozenset({CAP_IPA})), timeout=0.2
    )
    assert outcomes[0].status == "errored" and "timeout" in (outcomes[0].reason or "").lower()


def test_runner_returns_promptly_on_hung_check():
    def slow(ctx):
        time.sleep(1.0)

    started = time.monotonic()
    outcomes = run_checks(
        [_check("slow", frozenset({CAP_IPA}), slow)], _ctx(frozenset({CAP_IPA})), timeout=0.1
    )
    elapsed = time.monotonic() - started
    assert outcomes[0].status == "errored" and "timeout" in (outcomes[0].reason or "").lower()
    assert elapsed < 0.8


def test_body_raised_timeout_is_reported_as_body_error():
    def socketish(ctx):
        raise TimeoutError("connection timed out")

    outcomes = run_checks(
        [_check("t", frozenset({CAP_IPA}), socketish)], _ctx(frozenset({CAP_IPA})), timeout=5.0
    )
    assert outcomes[0].status == "errored"
    assert outcomes[0].reason == "TimeoutError: connection timed out"


def test_ok_check_collects_findings_in_order():
    f = Finding("i", "c", "t", (), "info", "confirmed", (), "n", "")
    outcomes = run_checks(
        [_check("ok", frozenset({CAP_IPA}), lambda ctx: [f])], _ctx(frozenset({CAP_IPA}))
    )
    assert outcomes[0].status == "ok" and outcomes[0].findings == (f,)


def test_runner_timeout_survives_cancelled_future(monkeypatch):
    """Audit P1-3b: shutdown(cancel_futures=True) makes a never-started
    future CANCELLED (a done state); future.exception() then raises
    CancelledError, which must not escape run_checks and abort the run."""
    import concurrent.futures

    import dokimos.checks.runner as runner_mod
    from dokimos.checks.registry import Check

    class FakeFuture:
        def __init__(self):
            self._cancelled = False

        def result(self, timeout=None):
            raise concurrent.futures.TimeoutError()

        def done(self):
            return True

        def cancelled(self):
            return self._cancelled

        def exception(self):
            raise concurrent.futures.CancelledError()

    class FakeExecutor:
        def __init__(self, max_workers=1):
            self.future = FakeFuture()

        def submit(self, fn, *a, **kw):
            return self.future

        def shutdown(self, wait=False, cancel_futures=False):
            if cancel_futures:
                self.future._cancelled = True

    monkeypatch.setattr(runner_mod.concurrent.futures, "ThreadPoolExecutor", FakeExecutor)
    from pathlib import Path as _Path

    from dokimos.checks.context import CheckContext

    ctx = CheckContext(
        run=None,
        ipa_path=_Path("a.ipa"),
        binary_path=_Path("b"),
        plist_path=_Path("p"),
        bundle_id="x",
        provenance=None,
    )
    check = Check("c", "d", (), frozenset(), run=lambda ctx: [])
    outcomes = runner_mod.run_checks([check], ctx, timeout=0.01)
    assert outcomes[0].status == "errored"
    assert "timeout after" in outcomes[0].reason


def test_outcome_carries_mastg_refs_on_all_paths():
    from dokimos.checks.registry import Check

    ok = Check(
        name="ok",
        description="d",
        masvs_refs=("MASVS-STORAGE-1",),
        mastg_refs=("MASTG-TEST-0215",),
        requires=frozenset({CAP_IPA}),
        run=lambda ctx: [],
    )
    skip = Check(
        name="skip",
        description="d",
        masvs_refs=(),
        mastg_refs=("MASTG-TEST-0296",),
        requires=frozenset({"nope"}),
        run=lambda ctx: [],
    )
    boom = Check(
        name="boom",
        description="d",
        masvs_refs=(),
        mastg_refs=("MASTG-TEST-0302",),
        requires=frozenset({CAP_IPA}),
        run=lambda ctx: 1 / 0,
    )
    outcomes = run_checks([ok, skip, boom], _ctx(frozenset({CAP_IPA})))
    assert [o.mastg_refs for o in outcomes] == [
        ("MASTG-TEST-0215",),
        ("MASTG-TEST-0296",),
        ("MASTG-TEST-0302",),
    ]


def test_mastg_refs_default_empty():
    from dokimos.checks.registry import Check

    check = Check(
        name="x", description="d", masvs_refs=(), requires=frozenset(), run=lambda ctx: []
    )
    assert check.mastg_refs == ()
