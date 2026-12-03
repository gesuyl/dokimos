import json
import plistlib
import zipfile
from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.run import RunDeps, RunOutcome, run_assessment


def make_fixture_like_ipa(tmp_path: Path, secret: bytes = b"DOKIMOS_FX_API_2f8d1c64b09a") -> Path:
    ipa = tmp_path / "VulnFixture.ipa"
    binary = b"header\x00" + secret + b"\x00trailer"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/VulnFixture.app/Info.plist",
            plistlib.dumps(
                {"CFBundleIdentifier": "com.dokimos.fixture", "CFBundleExecutable": "VulnFixture"}
            ),
        )
        zf.writestr("Payload/VulnFixture.app/VulnFixture", binary)
    return ipa


def test_static_only_run_finds_secret(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)  # CWD fallback in test
    outcome = run_assessment(make_fixture_like_ipa(tmp_path), DokimosConfig(), static_only=True)
    assert isinstance(outcome, RunOutcome)
    assert outcome.report_path.is_file() and outcome.findings_path.is_file()
    import json

    data = json.loads(outcome.findings_path.read_text())
    by_check = {c["check"]: c for c in data["checks"]}
    assert by_check["hardcoded-secrets"]["status"] == "ok"
    assert any(
        f["status"] == "needs-manual-review" for f in by_check["hardcoded-secrets"]["findings"]
    )


def test_static_only_report_renders_markdown(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import dokimos.evidence.store as store_mod

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    outcome = run_assessment(make_fixture_like_ipa(tmp_path), DokimosConfig(), static_only=True)
    md = outcome.report_path.read_text()
    assert "# Security Assessment" in md and "## Skipped / errored checks" in md


def test_appstore_ipa_aborts_static_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from dokimos.intake.provenance import Provenance
    from dokimos.pipeline.run import RunAborted

    ipa = make_fixture_like_ipa(tmp_path)
    run = RunDeps(
        install=None,
        inspect=lambda p: Provenance("appstore", 1, "c", None, "encrypted"),
        extract=None,
    )
    with pytest.raises(RunAborted) as exc:
        run_assessment(ipa, DokimosConfig(), static_only=True, deps=run)
    assert "deferred" in str(exc.value) or "deferred" in exc.value.diagnosis
    manifests = list((tmp_path / "runs").glob("*/manifest.json"))
    assert manifests, "the abort path must leave the partial manifest behind"


def test_static_run_honors_deps_checks_seam(tmp_path, monkeypatch):
    """Audit P2-5: the static path must go through the same deps.checks seam
    as the full path (it previously read the module global directly)."""
    monkeypatch.chdir(tmp_path)
    import json

    import dokimos.evidence.store as store_mod
    from dokimos.checks.secrets import CHECK as SECRETS_CHECK

    monkeypatch.setattr(store_mod, "worktree_root", lambda: None)
    outcome = run_assessment(
        make_fixture_like_ipa(tmp_path),
        DokimosConfig(),
        static_only=True,
        deps=RunDeps(checks=lambda: (SECRETS_CHECK,)),
    )
    data = json.loads(outcome.findings_path.read_text())
    assert [c["check"] for c in data["checks"]] == ["hardcoded-secrets"]


def test_static_checks_reuse_one_printable_strings_extraction(tmp_path, monkeypatch):
    from unittest.mock import Mock

    import dokimos.checks.context as context

    calls = []
    read_bytes = Path.read_bytes

    def counted(path):
        if path.parent.name == "app" and path.name != "Info.plist":
            calls.append(path)
        return read_bytes(path)

    extraction = Mock(wraps=context.extract_strings)
    monkeypatch.setattr(context, "extract_strings", extraction)
    monkeypatch.setattr(Path, "read_bytes", counted)
    monkeypatch.chdir(tmp_path)
    result = run_assessment(make_fixture_like_ipa(tmp_path), DokimosConfig(), static_only=True)
    by_name = {row["check"]: row for row in json.loads(result.findings_path.read_text())["checks"]}

    for name in ("api-usage-scan", "plist-audit", "hardcoded-secrets"):
        assert by_name[name]["status"] == "ok"
    assert len(calls) == 1
    extraction.assert_called_once()
