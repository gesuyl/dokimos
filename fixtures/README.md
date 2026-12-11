# VulnFixture — the dokimos fixture app

VulnFixture is a synthetic iOS app for exercising Dokimos without a real
app package. The VM acceptance check looks for the planted secret and
storage issues plus an HTTPS observation flagged for manual review.

| # | Planted issue | Where | Fired by |
|---|---|---|---|
| 1 | Hardcoded secret `DOKIMOS_FX_API_2f8d1c64b09a` | `HardcodedSecrets.apiKey`, compiled into the binary | — (static) |
| 2 | Plaintext storage of the session token | `UserDefaults` key `session-token` **and** `Documents/session.txt` | Login |
| 3 | Unprotected keychain item | `SecItemAdd` with `kSecAttrAccessibleAlways`, service `com.dokimos.fixture` | Login |
| 4 | No certificate pinning | stock `URLSession` POST with `X-Api-Key` to `https://fixture.dokimos.test/api/login` | Login |

## Build

    cd fixtures && ./build-fixture.sh                # unsigned ipa → out/VulnFixture.ipa
    cd fixtures && ./build-fixture.sh --team ABC123  # dev-signed (get-task-allow) ipa

Builds require Xcode and XcodeGen. The unsigned IPA works with
`uv run dokimos run out/VulnFixture.ipa --static-only` from `fixtures/`, and
with `--allow-unsigned` for VM installs.

From the repo root, use `make fixture-static` to verify static findings
or `make fixture-run` to verify the full assessment on a VM. To check the
built fixture alone, run `python3 fixtures/verify-fixture.py`.

## Static-analysis markers

| Planted static | Where | Consuming check |
|---|---|---|
| `NSPhotoLibraryUsageDescription: save photos for reports` | `project.yml` `info.properties` → Info.plist | `plist-audit` inventory (present and non-empty ⇒ no purpose finding) |
| ATS exception domain `cleartext.dokimos.test` (`NSExceptionAllowsInsecureHTTPLoads` + `NSIncludesSubdomains`) | same | `plist-audit` → `plist-ats-domain-1` confirmed |
| URL scheme `vulnfixture` (`CFBundleURLTypes`, role Editor, name `com.dokimos.fixture`) | same | `plist-audit` inventory notes (`url-type:…`) |
| Jailbreak-indicator literals `/Applications/Cydia.app`, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt` | `JailbreakProbe.paths` in `VulnFixtureApp.swift`, kept alive through Release `-O` by the login catch-path reference | `api-usage-scan` jailbreak-detection lead |

## Source-analysis markers

| Planted source | Where | Consuming family |
|---|---|---|
| `print("login token: …")` | `login()` in `VulnFixtureApp.swift` | `sensitive-logging` |
| `Int.random(in: 0..<1_000_000)` | `login()` (`deviceSalt`) | `insecure-random` |
| `NSKeyedUnarchiver.unarchiveObject(with:)` | `LegacySupport.decodeBlob`, called from `login()` | `insecure-deserialization` |
| `http://api.dokimos.test/dev-config` | `LegacySupport.devEndpoint`, kept alive through Release `-O` by the login catch-path reference | `hardcoded-http-urls` |

## Runtime (data-at-rest / interfaces) markers

| Planted runtime | Where | Consuming check |
|---|---|---|
| Session token written to the system log (`NSLog`) | `login()` in `VulnFixtureApp.swift` | `sensitive-logging` (confirmed) |
| Session token copied to `UIPasteboard.general` | `login()` in `VulnFixtureApp.swift` | `pasteboard-leakage` (confirmed) |
| App-switcher snapshot left in the container (no opt-out) | OS default at `Library/SplashBoard/Snapshots` | `background-snapshot` |
| Exported URL scheme `vulnfixture` | `project.yml` `CFBundleURLTypes` | `url-scheme-fuzz` (inventory) |

## UI automation fixture

Build VulnFixtureV2 with `./build-fixture.sh --app v2`. It includes editable
fields, controls, alerts, sheets, a web view, and an accessible activity log
for testing MCP reads and input.

| Planted behavior | Where (v2) | Lead class |
|---|---|---|
| Hardcoded key `DOKIMOS_V2_API_77c0ffee12da` | `V2Plants.legacyKey` | binary hardcoded-secrets; source-secrets |
| Session token → UserDefaults (Remember me + Login) | `LoginView.login()` | unencrypted-storage / plaintext storage |
| Keychain item with `kSecAttrAccessibleAlways` | `VaultView.storeLegacyKey()` | weak keychain accessibility |
| Legacy key written to plaintext Documents file | `VaultView.writeTokenFile()` | plaintext file storage |
| `Int.random` decides wheel payouts | `WalletView.spinWheel()` | insecure-random |
| Cleartext `http://dev.dokimos.test/config` default URL (+ ATS exception domain) | `V2Plants.devConfigURL`, `project.yml` | hardcoded-http-urls / ATS |

## Network fixture

Build VulnFixtureV3 with `./build-fixture.sh --v3` and set `MITM_CA` to the
proxy CA certificate used by the fixture. The build embeds its pin.
`./v3-mocks.sh` registers the fixture's response rules with the local
proxy. Use `--dry-run` to print the rules.
