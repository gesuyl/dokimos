import json
import plistlib
import zipfile
from pathlib import Path

import pytest

from dokimos.config import DokimosConfig
from dokimos.pipeline.run import RunDeps, RunOutcome, run_assessment
from tests.intake.test_macho import build_thin


def make_fixture_like_ipa(
    tmp_path: Path,
    secret: bytes = b"DOKIMOS_FX_API_2f8d1c64b09a",
    *,
    plist_overrides: dict | None = None,
    executable: bytes | None = None,
) -> Path:
    ipa = tmp_path / "VulnFixture.ipa"
    binary = build_thin(0) + b"\x00" + secret + b"\x00" if executable is None else executable
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/VulnFixture.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.dokimos.fixture",
                    "CFBundleExecutable": "VulnFixture",
                    **(plist_overrides or {}),
                }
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
    assert data["scope"]["binaries"] == [
        {"path": "Payload/VulnFixture.app/VulnFixture", "kind": "main"}
    ]


def test_static_cli_keeps_report_and_exits_two_when_a_check_errors(tmp_path, monkeypatch, capsys):
    from dokimos import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    ipa = make_fixture_like_ipa(tmp_path, plist_overrides={"NSAppTransportSecurity": "invalid"})

    assert cli.main(["run", str(ipa), "--static-only"]) == 2
    printed = capsys.readouterr()
    assert "run incomplete:" in printed.out
    assert "plist-audit errored" in printed.err
    [report] = (tmp_path / "runs").glob("*/findings.json")
    data = json.loads(report.read_text())
    checks = {item["check"]: item for item in data["checks"]}
    assert checks["plist-audit"]["status"] == "errored"
    assert data["scope"]["incomplete_reasons"] == ["plist-audit errored"]


def test_static_cli_rejects_non_macho_input(tmp_path, monkeypatch, capsys):
    from dokimos import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: DokimosConfig())
    ipa = make_fixture_like_ipa(tmp_path, executable=b"ordinary fixture text")

    assert cli.main(["run", str(ipa), "--static-only"]) == 1
    assert "Mach-O" in capsys.readouterr().err
    assert not list((tmp_path / "runs").glob("*/findings.json"))


def test_static_run_reports_framework_findings_and_skipped_binary(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ipa = make_fixture_like_ipa(tmp_path)
    framework = "Payload/VulnFixture.app/Frameworks/Marker.framework/Marker"
    invalid = "Payload/VulnFixture.app/Frameworks/Broken.dylib"
    with zipfile.ZipFile(ipa, "a") as archive:
        archive.writestr(framework, build_thin(0) + b"\x00fixture isExcludedFromBackup\x00")
        archive.writestr(invalid, b"not a Mach-O")

    outcome = run_assessment(ipa, DokimosConfig(), static_only=True)
    data = json.loads(outcome.findings_path.read_text())
    assert {"path": framework, "kind": "framework"} in data["scope"]["binaries"]
    assert [item["path"] for item in data["scope"]["skipped_artifacts"]] == [invalid]
    assert outcome.incomplete_reasons == ("1 packaged component(s) skipped",)
    findings = next(c["findings"] for c in data["checks"] if c["check"] == "api-usage-scan")
    assert any(framework in finding["notes"] for finding in findings)


def test_static_run_keeps_main_plist_findings_when_extension_policy_is_invalid(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    ipa = make_fixture_like_ipa(
        tmp_path, plist_overrides={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    )
    extension = "Payload/VulnFixture.app/PlugIns/Widget.appex"
    with zipfile.ZipFile(ipa, "a") as archive:
        archive.writestr(extension + "/Widget", build_thin(0))
        archive.writestr(
            extension + "/Info.plist",
            plistlib.dumps({"CFBundleExecutable": "Widget", "NSAppTransportSecurity": "invalid"}),
        )

    outcome = run_assessment(ipa, DokimosConfig(), static_only=True)
    data = json.loads(outcome.findings_path.read_text())
    check = next(c for c in data["checks"] if c["check"] == "plist-audit")
    assert check["status"] == "errored"
    assert extension in check["reason"]
    assert any(f["id"] == "plist-ats-1" for f in check["findings"])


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
