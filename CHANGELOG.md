# Changelog

## Unreleased

- **Breaking:** guest control is re-based on vphone 2.x (`vphoned` +
  `vphone-launchpad` 2.19.x); the 1.x Frida/SSH stack is retired and `control=2x`
  is the only substrate. The validated floor is vphone-launchpad 2.19.x,
  iOS 27.2 (24B119), iPhone17,3. `apps.install` (host re-sign) replaces the old
  install routes; `paramiko` is no longer a dependency.
- New checks: data-at-rest (`sensitive-logging`, `pasteboard-leakage`,
  `background-snapshot`) and interfaces (`url-scheme-fuzz`, opt-in delivery).
- Opt-in Frida deep mode (`frida_deep`): pre-TLS request capture, keychain
  operations, a TLS-trust bypass, and a time-bounded memory secret scan.
- `hardcoded-secrets` is scoped to app-owned code (vendored SDKs and the Swift
  runtime are skipped) and adds a credential-literal tier.

## v0.1.0 — 2026-12-02 13:17:12 EST

- Static IPA assessment and optional Swift source scanning.
- VM-backed iOS assessments with evidence collection and findings mapped to
  OWASP MASVS and MASTG.
- Reusable VM templates for repeated assessments of the same IPA.
- An MCP server for launching assessments and inspecting results.

Start with the [static quickstart](README.md#static-quickstart) or see an
[example finding](examples/static-report.md). The validated VM setup is
vphone-cli 1.0.12, iOS 26.1 (23B85), iPhone17,3, and the `jb` variant.
[VM requirements](README.md#vm-requirements)
