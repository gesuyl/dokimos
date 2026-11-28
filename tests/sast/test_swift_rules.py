# tests/sast/test_swift_rules.py
import pytest

from dokimos.sast.engine import scan
from dokimos.sast.source import enumerate_sources
from dokimos.sast.swift_rules import RULES

BY_ID = {r.id: r for r in RULES}


def test_fourteen_families_with_pinned_ids():
    assert [r.id for r in RULES] == [
        "webview-deprecated",
        "webview-file-origin",
        "webview-js-bridge",
        "urlsession-cert-bypass",
        "wknav-cert-bypass",
        "urlsession-tls-min",
        "network-framework-tls",
        "insecure-random",
        "sensitive-logging",
        "unencrypted-storage",
        "source-secrets",
        "hardcoded-http-urls",
        "insecure-deserialization",
        "keychain-weak-accessibility",
    ]


def test_every_mastg_ref_exists_in_catalog():
    from dokimos.mastg.catalog import load_catalog

    known = load_catalog().by_id()
    for rule in RULES:
        for ref in rule.mastg_refs:
            assert ref in known, f"{rule.id} references unknown {ref}"


def test_keychain_family_is_masvs_only():
    assert BY_ID["keychain-weak-accessibility"].mastg_refs == ()
    assert BY_ID["keychain-weak-accessibility"].masvs_refs == ("MASVS-STORAGE-2",)


@pytest.mark.parametrize(
    ("rule_id", "hits", "misses"),
    [
        ("webview-deprecated", ["let v = UIWebView()"], ["let v = WKWebView()"]),
        (
            "webview-file-origin",
            ["webView.loadFileURL(u, allowingReadAccessTo: d)"],
            ["webView.load(u)"],
        ),
        ("webview-js-bridge", ["webView.evaluateJavaScript(js)"], ["webView.evaluateJavaScript"]),
        (
            "urlsession-tls-min",
            ["c.TLSMinimumSupportedProtocolVersion = .TLSv1"],
            ["c.TLSMinimumSupportedProtocolVersion = .TLSv1_2"],
        ),
        (
            "insecure-random",
            ["let salt = Int.random(in: 0..<10)"],
            ["let salt = SecRandomCopyBytes(8)"],
        ),
        (
            "hardcoded-http-urls",
            ['let u = "http://api.test/x"'],
            ['let u = "http://localhost:8080/x"', 'let u = "https://api.test/x"'],
        ),
        (
            "insecure-deserialization",
            ["NSKeyedUnarchiver.unarchiveObject(with: d)"],
            ["NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(d)"],
        ),
        (
            "keychain-weak-accessibility",
            ["q[kSecAttrAccessible] = kSecAttrAccessibleAlways"],
            ["q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly"],
        ),
    ],
)
def test_families_fire_on_canonical_snippets(tmp_path, rule_id, hits, misses):
    files = {f"H{i}.swift": text for i, text in enumerate(hits + misses)}
    root = tmp_path / "src"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text + "\n")
    found = scan(root, enumerate_sources(root).files, [BY_ID[rule_id]])
    hit_files = {h.path for h in found}
    for i in range(len(hits)):
        assert f"H{i}.swift" in hit_files, f"{rule_id} must fire on: {hits[i]}"
    for i in range(len(hits), len(hits) + len(misses)):
        assert f"H{i}.swift" not in hit_files, (
            f"{rule_id} must NOT fire on: {misses[i - len(hits)]}"
        )


def test_sensitive_logging_needs_keyword_in_call(tmp_path):
    (tmp_path / "Ok.swift").write_text('print("hello world")\n')
    (tmp_path / "Bad.swift").write_text('print("login token: " + token)\n')
    found = scan(tmp_path, enumerate_sources(tmp_path).files, [BY_ID["sensitive-logging"]])
    assert [h.path for h in found] == ["Bad.swift"]


def test_source_secrets_matches_keyword_adjacent_literal(tmp_path):
    (tmp_path / "S.swift").write_text(
        'let apiKey = "DOKIMOS_FX_API_2f8d1c64b09a"\nlet label = "just words here"\n'
    )
    found = scan(tmp_path, enumerate_sources(tmp_path).files, [BY_ID["source-secrets"]])
    assert [h.line for h in found] == [1]
