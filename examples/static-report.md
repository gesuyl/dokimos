# Example static assessment

This excerpt shows one finding from Dokimos's synthetic iOS app,
VulnFixture. Run `make fixture-static` to reproduce it on a Mac with
Xcode and XcodeGen. [Fixture source](../fixtures/fixture-app/project.yml)

## ATS exception for cleartext.dokimos.test allows cleartext HTTP

| Field | Value |
|---|---|
| Check | `plist-audit` |
| Finding ID | `plist-ats-domain-1` |
| Severity | Medium |
| Status | Confirmed |
| MASVS | `MASVS-NETWORK-1` |
| MASTG | `MASTG-TEST-0322` |
| Evidence in the run directory | `evidence/plist/inventory.json` |

The IPA's `Info.plist` sets `NSExceptionAllowsInsecureHTTPLoads` to
`true` for `cleartext.dokimos.test` under `NSAppTransportSecurity` →
`NSExceptionDomains`. The inventory JSON records that setting, which is
the evidence for the confirmed finding.

Excerpt from `evidence/plist/inventory.json`:

```json
{
  "ats": {
    "NSExceptionDomains": {
      "cleartext.dokimos.test": {
        "NSExceptionAllowsInsecureHTTPLoads": true,
        "NSIncludesSubdomains": true
      }
    }
  }
}
```
