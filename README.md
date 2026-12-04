# Dokimos

Dokimos assesses iOS app packages and produces evidence-backed findings mapped
to OWASP MASVS and MASTG. Static checks run without a VM. Full assessments use
a fresh clone of a pinned vphone-cli VM. An MCP server exposes the same
assessment and evidence tools to clients.

## Static quickstart

Install Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), and a Git
client that can clone SHA-256 repositories (verified with Git 2.54).

```sh
git clone https://github.com/gesuyl/dokimos.git
cd dokimos
uv sync --locked
uv run dokimos run app.ipa --static-only
```

Replace `app.ipa` with the path to your app package. The command prints
the paths to the Markdown report and JSON findings. See an
[example finding](examples/static-report.md) from the synthetic fixture.
On a Mac with Xcode and XcodeGen, `make fixture-static` builds and
assesses that fixture.

Use `uv run dokimos intake app.ipa` to check package provenance. Add
`--source ./app-source` to the static assessment to include source checks.
Run `uv run dokimos coverage` to see the MASTG coverage matrix.

The global matrix lists configured mappings and partial support. Each report
records which checks ran, which were skipped or errored, and the packaged
components and Swift source included in the run. Static scans exit with status
`2` when a check errors or part of the requested input could not be inspected.
The report is still saved for review.

Reports and evidence are written under `runs/`. Evidence may contain
credentials, personal information, or app binaries. Keep it local and redact
any excerpts before sharing them. App Store packages with FairPlay-encrypted
executables are currently unsupported.

## VM requirements

- Apple Silicon Mac with macOS 15 or later, configured for Research Guests
  and AMFI. [vphone-cli host setup](https://github.com/Lakr233/vphone-cli/tree/1.0.12#prerequisites)
- vphone-cli 1.0.12 with its matching `rpcserver_ios`, iOS 26.1 (23B85),
  iPhone17,3, and the `jb` variant.
- One running VM at a time.

Run `uv run dokimos preflight` to validate the host. If preflight flags
amfidont, run `sudo -b scripts/amfidont_supervisor.sh` from the checkout
and rerun preflight.

## Run with a VM

```sh
uv run dokimos env ensure
uv run dokimos run app.ipa
uv run dokimos attach <run-dir> --no-shell
```

The proxy records HTTP and HTTPS observations during the VM drive. Reports count
each request once and flag app attribution for manual review.

Use `dokimos env ensure --export` to back up the golden VM. Use
`dokimos env list` to list VMs and `dokimos env clean` to remove assessment
clones. Use `dokimos env clean --dry-run` to preview them. Add `--clean` to
a run to remove its clone after success.

`dokimos env clean --runs --keep 30` prunes older evidence directories.
Add `--dry-run` to preview the removals, or place a `PINNED` file in a run
directory to keep it. Pruning can run when the store is idle.

For repeated assessments of the same IPA, prepare a local VM template once:

```sh
uv run dokimos env prepare-app app.ipa
uv run dokimos run app.ipa --reuse-template
```

Use `dokimos install app.ipa --reuse-template` for install and traffic
verification only. Add `--allow-unsigned` for unsigned fixtures. The
template is a stopped VM bundle in the local vphone library, keyed by the IPA's
SHA-256. A match with a registered app records `template` as the install
route in the run manifest. A missing template or registration uses the
regular install path. Each run gets its own clone, so `--clean` can remove
that clone and the template remains available for later runs. Use
`vphone-cli vm list` to find template names for local removal.

To install onto an already running assessment VM, use
`dokimos install app.ipa --vm <name>`. TrollStore installs on guests with
at least eight minutes of uptime can skip the post-install wait if
registration is confirmed.

## MCP

Use `uv run dokimos mcp` as a stdio server from the checkout. The tools expose
assessment status, findings, VM interaction, and playbook lookup. Poll an
asynchronous run or install using its status tool. Use `vm_rebind` to reconnect
to an existing session.

`vm_capture(collector, name)` replaces the `command` argument with two
choices. Use `os_arch` for the guest OS and architecture or `disk_capacity`
for root filesystem capacity. The tool returns an exit status and a run-relative
evidence path. For app-specific evidence, review existing run artifacts with
the operator. Cite relevant artifacts for a `needs-manual-review` finding or
use `agent_notes` to hand off a review when no relevant artifacts are available.

## Develop and verify

- `make test` runs the automated test suite.
- `make lint` checks lint, formatting, and types.
- `make fixture-static` builds the [synthetic fixture](fixtures/README.md)
  and checks its static findings. It requires Xcode and XcodeGen.
- `make fixture-run` exercises the fixture on the configured VM host and
  verifies its findings and evidence.

See the [contributor instructions](AGENTS.md). To regenerate the
OWASP index from a local MASTG checkout, run
`uv run python scripts/gen_mastg_catalog.py --repo /path/to/mastg`.

Dokimos code is available under the [MIT License](LICENSE).

## Third-party notices

### OWASP Mobile Application Security Testing Guide

`dokimos/mastg/catalog.json` contains an extracted index of iOS test titles,
identifiers, classifications, and links from the
[OWASP Mobile Application Security Testing Guide](https://github.com/OWASP/mastg).
It reorganizes the source metadata as JSON. The catalog records the source
revision in its `source_commit` field.

Copyright © The OWASP Foundation. The upstream MASTG is available under
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/).
See the [OWASP copyright and license notice](https://mas.owasp.org/MASTG/0x02a-Frontispiece/#copyright-and-license).
The same license applies to the extracted OWASP catalog material in this checkout.

### External dependencies

[vphone-cli](https://github.com/Lakr233/vphone-cli) and the dependencies in
`uv.lock` are installed separately and retain their upstream license terms.
