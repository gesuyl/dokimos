# tests/checks/test_storage.py
import hashlib
import json
from pathlib import Path

from dokimos.checks.context import CAP_APP, CAP_IPA, CAP_SSH, CheckContext
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.checks.storage import CHECK
from dokimos.evidence.store import RunStore

TOKEN = "tok_0f8e7d6c-1111-2222-3333-444455556666"


def _snapshot(path: Path, *, extra_file: bool, token: str | None) -> Path:
    data: dict = {
        "container": "/cnt",
        "files": [{"path": "/cnt/Other/known.txt", "size": 3, "sha256": "0" * 64}],
        "texts": {},
        "plists": {},
    }
    if extra_file:
        data["files"].append(
            {
                "path": "/cnt/Documents/session.txt",
                "size": len(token or ""),
                "sha256": hashlib.sha256((token or "").encode()).hexdigest(),
            }
        )
        data["texts"]["Documents/session.txt"] = token or "nothing interesting"
    if token:
        data["plists"]["Library/Preferences/com.dokimos.fixture.plist"] = {"session-token": token}
    path.write_text(json.dumps(data))
    return path


def _ctx(tmp_path, before: Path, after: Path) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_SSH}),
        snapshots={"before": before, "after": after},
    )


def test_token_in_new_file_and_plist_finds_two_confirmed(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token=TOKEN)
    findings = CHECK.run(_ctx(tmp_path, before, after))
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {"storage-file-1", "storage-pref-1"}
    for f in findings:
        assert f.status == "confirmed" and f.severity == "high"
        assert f.masvs_refs == ("MASVS-STORAGE-1",)
        assert TOKEN not in f.preview and "<redacted:" in f.preview


def test_clean_diff_yields_no_findings(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token="just words, no tokens")
    assert CHECK.run(_ctx(tmp_path, before, after)) == []


def test_sibling_change_does_not_flag_unchanged_token_key(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    for snap in (before, after):
        data = json.loads(snap.read_text())
        data["plists"]["Library/Preferences/com.dokimos.fixture.plist"] = {
            "session-token": TOKEN,
            "theme": "dark" if snap is before else "light",
        }
        snap.write_text(json.dumps(data))
    assert CHECK.run(_ctx(tmp_path, before, after)) == []


def test_static_only_ctx_skips_via_runner(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token=TOKEN)
    ctx = _ctx(tmp_path, before, after)
    import dataclasses

    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "storage-plaintext")
    assert outcome.status == "skipped"
    assert "app" in (outcome.reason or "") and "ssh" in (outcome.reason or "")


def _hashless_pair(tmp_path: Path, before_size: int, after_size: int) -> tuple[Path, Path]:
    """Same-path oversized file on both sides, no sha256 (over the pull cap)."""

    def write(path: Path, size: int) -> Path:
        path.write_text(
            json.dumps(
                {
                    "container": "/cnt",
                    "files": [
                        {"path": "/cnt/Library/Caches/big.sqlite-wal", "size": size},
                    ],
                    "texts": {},
                    "plists": {},
                }
            )
        )
        return path

    return (
        write(tmp_path / "before.json", before_size),
        write(tmp_path / "after.json", after_size),
    )


def test_diff_tolerates_hashless_entries_on_both_sides(tmp_path):
    """Snapshots cap pulls at 4 MiB: oversized files carry path+size with no
    sha256. Same path + same size is NOT part of the diff; same path + changed
    size IS (path+size-only diff when both sides are hashless)."""
    before, after = _hashless_pair(tmp_path, 5 * 1024 * 1024, 5 * 1024 * 1024)
    ctx = _ctx(tmp_path, before, after)
    CHECK.run(ctx)
    diff = json.loads((ctx.run.artifact("storage/diff.json")).read_text())
    assert diff["files_new"] == []

    tmp2 = tmp_path / "grown"
    tmp2.mkdir()
    before, after = _hashless_pair(tmp2, 5 * 1024 * 1024, 6 * 1024 * 1024)
    ctx = _ctx(tmp2, before, after)
    CHECK.run(ctx)
    diff = json.loads((ctx.run.artifact("storage/diff.json")).read_text())
    assert [f["relpath"] for f in diff["files_new"]] == ["Library/Caches/big.sqlite-wal"]
    assert diff["files_new"][0]["sha256"] is None  # hashless flows through, no crash


def test_bearer_prefixed_and_bare_token_share_fingerprint(tmp_path):
    """Audit P3-4: _TOKEN's match started at 'Bearer ', so the same token
    fingerprinted differently bare vs in a header — correlation broke."""
    from dokimos.evidence.redact import fingerprint

    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    for snap in (before, after):
        data = json.loads(snap.read_text())
        data["texts"]["a.txt"] = "" if snap is before else TOKEN
        data["texts"]["b.txt"] = "" if snap is before else f"Authorization: Bearer {TOKEN}"
        snap.write_text(json.dumps(data))
    findings = CHECK.run(_ctx(tmp_path, before, after))
    assert len(findings) == 2
    fps: set[str] = set()
    for f in findings:
        # notes carry "... token fingerprint(s): <fp>[, <fp>...]"
        fps.update(f.notes.rsplit("fingerprint(s): ", 1)[1].split(", "))
    assert fps == {fingerprint(TOKEN)}, "bare and Bearer-prefixed must match"
