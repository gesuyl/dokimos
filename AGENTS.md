# Contributing to Dokimos

- Read the README before changing host setup, fixture tooling, or run behavior.
- Keep host and guest access behind the environment layer. Use the existing
  check registry, capability declarations, and shared finding model.
- Preserve the pinned VM floor and fixture expectations. Treat a pin change
  as a separate task and verify it against the synthetic fixtures.
- Report environment failures as diagnoses and missing check capabilities as
  skipped checks with reasons. Reserve confirmed findings for reproduced evidence.
- Keep assessment evidence, app packages, generated binaries, and credentials
  out of Git. Use synthetic data in tests and redact any external evidence excerpt.
- Run `make test` and `make lint` before submitting changes. Run the relevant
  fixture check for changes that affect assessment results and report any VM
  verification that was unavailable.
