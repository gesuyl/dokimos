import json

from dokimos.checks.context import CAP_IPA, CAP_SOURCE, CheckContext
from dokimos.checks.runner import run_checks
from dokimos.checks.source_scan import CHECK
from dokimos.evidence.store import RunStore

SECRET = "DOKIMOS_FX_TOKEN_9f8e7d6c5b4a3928"


def _ctx(tmp_path, sources: dict[str, str]) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    src = tmp_path / "checkout"
    for name, text in sources.items():
        p = src / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text + "\n")
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=tmp_path / "p",
        bundle_id="x",
        provenance=None,
        source_root=src,
        capabilities=frozenset({CAP_IPA, CAP_SOURCE}),
    )


def test_planted_snippets_yield_needs_manual_findings_with_path_line(tmp_path):
    ctx = _ctx(
        tmp_path,
        {
            "App/Login.swift": f'print("login token: " + t)\nlet token = "{SECRET}"\n'
            'let u = "http://api.test/x"\nInt.random(in: 0..<9)',
        },
    )
    findings = CHECK.run(ctx)
    by_id = {f.id: f for f in findings}
    # The four planted families MUST fire; more (e.g. none here beyond them) is
    # allowed — the assertion is presence, never absence of other leads.
    expected = {
        "source-sensitive-logging-1",
        "source-source-secrets-1",
        "source-hardcoded-http-urls-1",
        "source-insecure-random-1",
    }
    assert expected <= set(by_id)
    for f in findings:
        assert f.status == "needs-manual-review"
        assert "App/Login.swift:" in f.notes
    assert by_id["source-source-secrets-1"].severity == "high"
    assert by_id["source-source-secrets-1"].mastg_refs == ("MASTG-TEST-0214",)


def test_secrets_evidence_stores_fingerprint_not_value(tmp_path):
    ctx = _ctx(tmp_path, {"App/K.swift": f'let apiKey = "{SECRET}"\n'})
    CHECK.run(ctx)
    data = json.loads((ctx.run.root / "evidence/source-scan/hits.json").read_text())
    blob = json.dumps(data)
    assert SECRET not in blob
    row = next(h for h in data["hits"] if h["family"] == "source-secrets")
    assert row["fingerprint"] and len(row["fingerprint"]) == 12


def test_low_entropy_secret_candidate_filtered_out(tmp_path):
    # 13 identical chars: matches the REGEX (>=12 in the literal, keyword 'token')
    # but Shannon entropy is 0.0 — far below MIN_ENTROPY 3.2 — so no lead fires.
    ctx = _ctx(tmp_path, {"App/K.swift": 'let token = "aaaaaaaaaaaaa"\n'})
    findings = CHECK.run(ctx)
    assert not [f for f in findings if f.id == "source-source-secrets-1"]


def test_empty_source_records_zero_files_visible(tmp_path):
    ctx = _ctx(tmp_path, {"App/OnlyObjectiveC.m": "#import <Foundation/Foundation.h>"})
    [outcome] = run_checks((CHECK,), ctx)
    assert outcome.status == "skipped"
    assert "No Swift files" in outcome.reason
    assert outcome.findings == ()
    data = json.loads((ctx.run.root / "evidence/source-scan/hits.json").read_text())
    assert data["files_scanned"] == 0


def test_safari_controller_and_normal_navigation_are_not_misclassified(tmp_path):
    ctx = _ctx(
        tmp_path,
        {
            "App/Browser.swift": """
        let view = SFSafariViewController(url: url)
        func decidePolicyFor() { handler(.allow) }
    """
        },
    )
    assert CHECK.run(ctx) == []


def test_excluded_dirs_not_scanned(tmp_path):
    ctx = _ctx(
        tmp_path,
        {
            "Pods/Dep.swift": 'print("login token: " + t)',
            "App/Ok.swift": "let a = 1",
        },
    )
    findings = CHECK.run(ctx)
    assert not [f for f in findings if f.id == "source-sensitive-logging-1"]


def test_matched_lines_redacted_in_evidence(tmp_path):
    # The planted literal is a >=12-char HIGH-entropy value so the source-secrets
    # row SURVIVES the entropy post-filter and this assertion actually examines
    # a hit — a low-entropy literal would be dropped and the check below would
    # pass vacuously (entropy("hunter2hunter2hunter2") == 2.807 < 3.2).
    planted = "Zq4#m9Wx2Lv8Rk"
    ctx = _ctx(tmp_path, {"App/B.swift": f'let password = "{planted}"\n'})
    CHECK.run(ctx)
    data = json.loads((ctx.run.root / "evidence/source-scan/hits.json").read_text())
    assert [h for h in data["hits"] if h["family"] == "source-secrets"], (
        "the high-entropy planted literal must yield a surviving source-secrets row"
    )
    assert all(planted not in h.get("matched_text_redacted", "") for h in data["hits"])
