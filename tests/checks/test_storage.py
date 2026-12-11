# tests/checks/test_storage.py
import hashlib
import json
import plistlib
from pathlib import Path

import pytest

from dokimos.checks.context import CAP_APP, CAP_IPA, CAP_STORAGE, CheckContext
from dokimos.checks.registry import CHECKS
from dokimos.checks.runner import run_checks
from dokimos.checks.storage import CHECK
from dokimos.evidence.store import RunStore
from dokimos.pipeline.plist_codec import PLIST_ENCODING, encode_plist_values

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


def _ctx(tmp_path, before: Path, after: Path, *, drive_completed: bool = True) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="com.dokimos.fixture",
        provenance=None,
        capabilities=frozenset({CAP_IPA, CAP_APP, CAP_STORAGE}),
        snapshots={"before": before, "after": after},
        drive_completed=drive_completed,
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


@pytest.mark.parametrize("changed", [False, True])
def test_legacy_xml_preferences_are_compared_once_per_key(tmp_path, changed):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    rel = "Library/Preferences/com.dokimos.fixture.plist"
    for snap in (before, after):
        data = json.loads(snap.read_text())
        values = {
            "session-token": TOKEN + "-changed" if changed and snap == after else TOKEN,
            "theme": "dark" if snap == before else "light",
        }
        data["plists"][rel] = values
        data["texts"][rel] = plistlib.dumps(values).decode()
        snap.write_text(json.dumps(data))

    ctx = _ctx(tmp_path, before, after)
    findings = CHECK.run(ctx)
    diff = json.loads(ctx.run.artifact("storage/diff.json").read_text())
    assert diff["texts_flagged"] == []
    assert [finding.id for finding in findings] == (["storage-pref-1"] if changed else [])


def test_tagged_preferences_compare_with_legacy_values(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    rel = "Library/Preferences/com.dokimos.fixture.plist"
    values = {"nested": {"$plist": ["literal", TOKEN]}}
    baseline = json.loads(before.read_text())
    baseline["plists"][rel] = values
    before.write_text(json.dumps(baseline))
    current = json.loads(after.read_text())
    current["plist_encoding"] = PLIST_ENCODING
    current["plists"][rel] = encode_plist_values(values)
    after.write_text(json.dumps(current))

    assert CHECK.run(_ctx(tmp_path, before, after)) == []


def test_preference_finding_masks_nested_plist_data(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    rel = "Library/Preferences/com.dokimos.fixture.plist"
    payload = b"private bytes"
    current = json.loads(after.read_text())
    current["plist_encoding"] = PLIST_ENCODING
    current["plists"][rel] = encode_plist_values({"session": {"blob": [payload], "token": TOKEN}})
    after.write_text(json.dumps(current))

    ctx = _ctx(tmp_path, before, after)
    (finding,) = CHECK.run(ctx)
    diff = json.loads(ctx.run.artifact("storage/diff.json").read_text())
    preview = diff["plists_flagged"][0]["keys"]["session"]["preview"]
    assert preview == finding.preview
    assert "<plist data>" in preview and "<redacted:" in preview
    assert payload.hex() not in preview and TOKEN not in preview


@pytest.mark.parametrize("source", ["text", "plist"])
@pytest.mark.parametrize(
    ("before_inventory", "reason"),
    [
        ("skipped", "baseline file could not be read"),
        ("hashless", "baseline contents were not pulled"),
        ("unavailable", "baseline {source} comparison is unavailable"),
    ],
)
def test_unavailable_baseline_content_does_not_confirm_a_change(
    tmp_path, source, before_inventory, reason
):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=False, token=None)
    rel = (
        "Documents/session.txt"
        if source == "text"
        else "Library/Preferences/com.dokimos.fixture.plist"
    )
    guest_path = f"/cnt/{rel}"
    before_data = json.loads(before.read_text())
    if before_inventory == "skipped":
        before_data["skipped"] = [{"path": guest_path, "error": "TimeoutError: synthetic failure"}]
    else:
        baseline = {"path": guest_path, "size": len(TOKEN)}
        if before_inventory == "unavailable":
            baseline["sha256"] = "0" * 64
        before_data["files"].append(baseline)
    before.write_text(json.dumps(before_data))
    after_data = json.loads(after.read_text())
    after_data[source + "s"][rel] = TOKEN if source == "text" else {"session-token": TOKEN}
    after_data["files"].append(
        {
            "path": guest_path,
            "size": len(TOKEN),
            "sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
        }
    )
    after.write_text(json.dumps(after_data))

    ctx = _ctx(tmp_path, before, after)
    assert CHECK.run(ctx) == []
    diff = json.loads(ctx.run.artifact("storage/diff.json").read_text())
    assert diff["comparisons_unavailable"] == [
        {"relpath": rel, "representation": source, "reason": reason.format(source=source)}
    ]
    if before_inventory == "skipped":
        assert diff["files_new"] == []


def test_equal_file_hashes_resolve_missing_baseline_representation(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=True, token=TOKEN)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token=TOKEN)
    baseline = json.loads(before.read_text())
    baseline["texts"].clear()
    before.write_text(json.dumps(baseline))

    ctx = _ctx(tmp_path, before, after)
    assert CHECK.run(ctx) == []
    diff = json.loads(ctx.run.artifact("storage/diff.json").read_text())
    assert diff["comparisons_unavailable"] == []


def test_static_only_ctx_skips_via_runner(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token=TOKEN)
    ctx = _ctx(tmp_path, before, after)
    import dataclasses

    ctx = dataclasses.replace(ctx, capabilities=frozenset({CAP_IPA}))
    outcomes = run_checks(CHECKS, ctx)
    outcome = next(o for o in outcomes if o.check == "storage-plaintext")
    assert outcome.status == "skipped"
    assert "app" in (outcome.reason or "") and "storage" in (outcome.reason or "")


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
    assert diff["comparisons_unavailable"] == [
        {
            "relpath": "Library/Caches/big.sqlite-wal",
            "representation": "file",
            "reason": "baseline contents were not pulled",
        }
    ]

    tmp2 = tmp_path / "grown"
    tmp2.mkdir()
    before, after = _hashless_pair(tmp2, 5 * 1024 * 1024, 6 * 1024 * 1024)
    ctx = _ctx(tmp2, before, after)
    CHECK.run(ctx)
    diff = json.loads((ctx.run.artifact("storage/diff.json")).read_text())
    assert [f["relpath"] for f in diff["files_new"]] == ["Library/Caches/big.sqlite-wal"]
    assert diff["files_new"][0]["sha256"] is None  # hashless flows through, no crash
    assert diff["comparisons_unavailable"][0]["representation"] == "file"


def test_diff_records_missing_after_fingerprint(tmp_path):
    before, after = _hashless_pair(tmp_path, 5 * 1024 * 1024, 5 * 1024 * 1024)
    baseline = json.loads(before.read_text())
    baseline["files"][0]["sha256"] = "0" * 64
    before.write_text(json.dumps(baseline))

    ctx = _ctx(tmp_path, before, after)
    assert CHECK.run(ctx) == []
    diff = json.loads(ctx.run.artifact("storage/diff.json").read_text())
    assert diff["files_new"] == []
    assert diff["comparisons_unavailable"] == [
        {
            "relpath": "Library/Caches/big.sqlite-wal",
            "representation": "file",
            "reason": "after snapshot contents were not pulled",
        }
    ]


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


def test_drive_abort_appends_caveat_to_findings(tmp_path):
    before = _snapshot(tmp_path / "before.json", extra_file=False, token=None)
    after = _snapshot(tmp_path / "after.json", extra_file=True, token=TOKEN)
    findings = CHECK.run(_ctx(tmp_path, before, after, drive_completed=False))
    assert findings
    assert all("UI drive did not complete" in f.notes for f in findings)
