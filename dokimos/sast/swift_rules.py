"""Swift source rules whose matches require manual review."""

from __future__ import annotations

from dokimos.sast.engine import Rule

RULES: tuple[Rule, ...] = (
    Rule(
        id="webview-deprecated",
        title="Deprecated WebView component in use",
        severity="medium",
        masvs_refs=("MASVS-PLATFORM-2",),
        mastg_refs=("MASTG-TEST-0331",),
        any_of=(r"\bUIWebView\b", r"\bSFSafariViewController\b"),
    ),
    Rule(
        id="webview-file-origin",
        title="WebView file-URL loading with read-access grant",
        severity="medium",
        masvs_refs=("MASVS-PLATFORM-2",),
        mastg_refs=("MASTG-TEST-0335",),
        any_of=(r"\.loadFileURL\(", r"allowingReadAccessTo:"),
    ),
    Rule(
        id="webview-js-bridge",
        title="JavaScript bridge usage (evaluateJavaScript / script message handler)",
        severity="low",
        masvs_refs=("MASVS-PLATFORM-2",),
        mastg_refs=("MASTG-TEST-0379", "MASTG-TEST-0380"),
        any_of=(r"\.evaluateJavaScript\(", r"WKScriptMessageHandler"),
    ),
    Rule(
        id="urlsession-cert-bypass",
        title="Server-trust credential accepted without visible evaluation",
        severity="medium",
        masvs_refs=("MASVS-NETWORK-2",),
        mastg_refs=("MASTG-TEST-0396",),
        all_of=(r"serverTrust", r"URLCredential\(trust:"),
        unless_any=(r"SecTrustEvaluate",),
    ),
    Rule(
        id="wknav-cert-bypass",
        title="WKNavigationDelegate allow-policy present (review host decisions)",
        severity="medium",
        masvs_refs=("MASVS-NETWORK-2",),
        mastg_refs=("MASTG-TEST-0397",),
        all_of=(r"decidePolicyFor", r"\.allow\b"),
    ),
    Rule(
        id="urlsession-tls-min",
        title="TLS minimum pinned to a deprecated protocol version",
        severity="medium",
        masvs_refs=("MASVS-NETWORK-1",),
        mastg_refs=("MASTG-TEST-0343",),
        any_of=(
            r"TLSMinimumSupportedProtocolVersion\s*=\s*\.TLSv1\b",
            r"TLSMinimumSupportedProtocolVersion\s*=\s*\.TLSv1_1\b",
            r"TLSMinimumSupportedProtocol\s*=\s*kTLSProtocol1\b",
            r"TLSMinimumSupportedProtocol\s*=\s*kTLSProtocolSSLv3",
            r"TLSMinimumSupportedProtocol\s*=\s*kTLSProtocolTLSv1\b",
            r"TLSMinimumSupportedProtocol\s*=\s*kTLSProtocolTLSv11\b",
        ),
    ),
    Rule(
        id="network-framework-tls",
        title="Custom TLS configuration via Network.framework (review options)",
        severity="low",
        masvs_refs=("MASVS-NETWORK-1",),
        mastg_refs=("MASTG-TEST-0344",),
        any_of=(r"NWProtocolTLS", r"sec_protocol_options_set_min_tls_protocol_version"),
    ),
    Rule(
        id="insecure-random",
        title="Non-cryptographic random API referenced",
        severity="low",
        masvs_refs=("MASVS-CRYPTO-1",),
        mastg_refs=("MASTG-TEST-0311",),
        any_of=(
            r"Int\.random\(",
            r"Double\.random\(",
            r"Float\.random\(",
            r"arc4random\(",
            r"\brand\(\)",
            r"\brandom\(\)",
        ),
    ),
    Rule(
        id="sensitive-logging",
        title="Logging call carrying a sensitive keyword",
        severity="medium",
        masvs_refs=("MASVS-STORAGE-1",),
        mastg_refs=("MASTG-TEST-0297",),
        any_of=(
            r"(?:print|NSLog|os_log|Logger)\s*[({][^)\n]{0,120}"
            r"(?i:token|password|passwd|secret|api[_-]?key|otp|session[_-]?id|\bpin\b)",
        ),
    ),
    Rule(
        id="unencrypted-storage",
        title="Sensitive keyword stored via unencrypted storage API / file protection disabled",
        severity="medium",
        masvs_refs=("MASVS-STORAGE-1",),
        mastg_refs=("MASTG-TEST-0300",),
        any_of=(
            r"UserDefaults[^\n]{0,80}(?i:token|password|secret|api[_-]?key|session)",
            r"FileProtectionType\.none",
            r"\.noFileProtection",
        ),
    ),
    Rule(
        id="source-secrets",
        title="Hardcoded secret candidate in source literal",
        severity="high",
        masvs_refs=("MASVS-CRYPTO-1",),
        mastg_refs=("MASTG-TEST-0214",),
        any_of=(
            r'(?i)\b(?:api|key|token|secret|password|credential)\w*[^\n]{0,40}"([^"\n]{12,})"',
        ),
    ),
    Rule(
        id="hardcoded-http-urls",
        title="Hardcoded cleartext http:// URL (non-localhost)",
        severity="medium",
        masvs_refs=("MASVS-NETWORK-1",),
        mastg_refs=("MASTG-TEST-0321",),
        any_of=(r"http://(?!127\.0\.0\.1|localhost\b)[^\"\s]*",),
    ),
    Rule(
        id="insecure-deserialization",
        title="Legacy unvalidated NSKeyedUnarchiver API",
        severity="medium",
        masvs_refs=("MASVS-CODE-1",),
        mastg_refs=("MASTG-TEST-0386",),
        any_of=(r"unarchiveObject\(with:", r"unarchiveObject\(withFile:"),
    ),
    Rule(
        id="keychain-weak-accessibility",
        title="Weak keychain accessibility constant in source",
        severity="medium",
        masvs_refs=("MASVS-STORAGE-2",),
        mastg_refs=(),
        any_of=(r"kSecAttrAccessibleAlways\b", r"kSecAttrAccessibleAfterFirstUnlock\b"),
    ),
)
