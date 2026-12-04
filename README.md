# Dokimos

Dokimos assesses iOS apps and produces evidence-backed findings mapped to
OWASP MASVS and MASTG. Run static checks from an IPA, use vphone-cli for VM
assessments, or connect through MCP.

## Static quickstart

Install Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), and a Git
client that can clone SHA-256 repositories (verified with Git 2.54).

```sh
git clone https://github.com/gesuyl/dokimos.git
cd dokimos
uv sync --locked
uv run dokimos run app.ipa --static-only
```

- Add `--source ./app-source` to scan Swift source.
- Run `uv run dokimos intake app.ipa` to check package provenance.
- Run `uv run dokimos coverage` to see the configured MASTG mappings.

The report shows which checks ran and what they inspected. Static scans exit
with status `2` when the scan is incomplete and still save the report. See the
[example finding](examples/static-report.md).

Reports, JSON findings, and evidence are saved under `runs/`. Keep evidence
local and redact it before sharing. FairPlay-encrypted executables are
unsupported.

## VM requirements

- Apple Silicon Mac with macOS 15 or later, configured for Research Guests
  and AMFI. [vphone-cli host setup](https://github.com/Lakr233/vphone-cli/tree/1.0.12#prerequisites)
- vphone-cli 1.0.12 with its matching `rpcserver_ios`, iOS 26.1 (23B85),
  iPhone17,3, and the `jb` variant.
- One running VM at a time.

Run `uv run dokimos preflight` first. If it flags amfidont, run
`sudo -b scripts/amfidont_supervisor.sh` from the checkout and rerun preflight.

## Run with a VM

```sh
uv run dokimos env ensure
uv run dokimos run app.ipa
uv run dokimos attach <run-dir> --no-shell
```

Proxy observations cover the VM drive window. App attribution requires review.

- Use `uv run dokimos env list` to list VMs and
  `uv run dokimos env ensure --export` to back up the golden VM.
- Add `--clean` to a run to remove its clone after success. Use
  `uv run dokimos env clean` for existing clones and add `--dry-run` to preview.
- Use `uv run dokimos env clean --runs --keep 30` to prune older run directories.
  Add `--dry-run` to preview or put a `PINNED` file in a run directory to keep it.

For repeated assessments, run `uv run dokimos env prepare-app app.ipa` once.
Add `--reuse-template` to `run` or `install` to clone the saved template.
If the template is unavailable, Dokimos uses the regular install path.
Use `uv run dokimos install app.ipa --vm <name>` to install on a running VM, and
`--allow-unsigned` for unsigned fixtures.

## MCP

Start the stdio server with `uv run dokimos mcp`. Use the status tools to
poll an asynchronous run or install, and `vm_rebind` to reconnect.

`vm_capture(collector, name)` accepts `os_arch` or `disk_capacity` and returns
a run-relative evidence path. Use existing run artifacts for app-specific
evidence and `agent_notes` to hand off manual review.

## Develop and verify

- `make test` and `make lint` run the CI checks.
- `make fixture-static` builds and scans the [synthetic fixture](fixtures/README.md).
  It requires Xcode and XcodeGen.
- `make fixture-run` verifies the fixture on the configured VM host.

See the [contributor instructions](AGENTS.md). Regenerate the OWASP index with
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
