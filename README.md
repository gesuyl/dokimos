# Dokimos

Dokimos assesses iOS apps and produces evidence-backed findings mapped to
OWASP MASVS and MASTG. Run static checks from an IPA, use vphone 2.x
(Launchpad) for VM assessments, or connect through MCP.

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

- Apple Silicon Mac with macOS 15 or later, configured for Research Guests.
- [vphone-launchpad](https://github.com/Lakr233/vphone-cli) 2.19.x with a
  `VPhone.bundle` installed, and one vphone 2.x machine (e.g. iPhone17,3,
  iOS 27.2). Host Setup must be finished (Developer Tools access + the
  privileged helper).
- One running machine at a time.

Run `uv run dokimos preflight` first — it checks Launchpad readiness, the Core
Bundle pin, SIP, and Research Guests.

## Provision a VM

From a fresh host, one command stands a machine up and keeps you out of the
Launchpad UI as much as the tooling allows:

```sh
uv run dokimos vm status          # what's ready, and what's next
uv run dokimos vm setup           # host only: app → Host Setup → Core Bundle
uv run dokimos vm create          # app → Host Setup → Core Bundle → create → boot
```

`dokimos vm setup` provisions the host without creating a machine: it installs
the app, opens it for the one-time **Host Setup**, and pins the Core Bundle.
Use it to finish Host Setup (or hand a host to someone) without committing to a
machine; `dokimos vm create` runs the same tiers and then creates + boots.

`dokimos vm create` downloads and installs `vphone-launchpad.app` from the pinned
release when it is missing, walks you through the one-time **Host Setup**
(Developer Tools access + the privileged helper) by opening the app and waiting,
then installs, verifies and pins the Core Bundle, creates the machine
(`download → patch → DFU restore → CFW → first boot`), and boots it. The create
pipeline is long, so its output is a BuildKit-style live view — the whole stage
list (find template → … → first boot), each stage ticked off as it runs, over a
fixed 6-line log tail — not the raw firehose; `--verbose` streams the raw log
and `--quiet` keeps only the stage list. Both degrade to plain output when
piped, so CI sees the full log.

Only two things are yours to do: **SIP + Research Guests** (a Recovery-OS
setting) and Host Setup's admin prompt. `dokimos vm status` names whichever is
unmet and the exact fix. `dokimos vm create` is idempotent — on a provisioned
host it reports each tier ready and touches nothing.

`vm create` (and `vm setup`) always run `bundle verify`, which re-arms the
`vphone-vm` AMFI allowlist; that allowlist is an in-memory patch lost on reboot
or an app reinstall, so it is re-applied rather than assumed. `vm status` runs it
too (shown as a `host verify` row); `--no-verify` keeps `vm status` read-only.

## Run with a VM

```sh
uv run dokimos run --vm <machine> app.ipa     # assess on a vphone 2.x machine
uv run dokimos run --static-only app.ipa      # no VM
```

Dokimos installs the IPA over the vphoned API (host re-sign + `apps.install`),
drives it element-gated, and reads the container, keychain and network for the
checks. `--clean` deletes the machine after success (default: keep it).

If `golden_name` names an absent machine and `iphone_source`/`cloudos_source`
are set in `dokimos.toml`, Dokimos creates it from a cached template first.

Proxy observations cover the 2.x drive window; app attribution requires review.

## MCP

Start the stdio server with `uv run dokimos mcp`. It exposes the assessment
tools (`dokimos_run_*`, `dokimos_list_*`) and the MASTG agent tools
(`agent_playbooks`, `agent_record_finding`, `agent_notes`). The 1.x interactive
`vm_*` tools retired with the 1.x stack.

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
