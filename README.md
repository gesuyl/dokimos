# Dokimos

Dokimos assesses iOS apps and produces evidence-backed findings mapped to
OWASP MASVS and MASTG. Run static checks from an IPA, use a vphone 2.x VM for
dynamic assessments, or connect through MCP.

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
- The vphone 2.x [Core Bundle](https://github.com/Lakr233/vphone-cli) 2.19.0
  (`VPhone.bundle`), and one vphone 2.x machine (e.g. iPhone17,3, iOS 27.2).
  `dokimos vm setup` downloads the bundle; the guest floor is pinned below.
- One running machine at a time.

Run `uv run dokimos preflight` first — it checks the Core Bundle, the
`vphone-escalator` AMFI grant, SIP, and Research Guests.

## Provision a VM

One command stands a machine up through the Core Bundle's `vphone-cli` — no
launchpad app:

```sh
uv run dokimos vm status          # what's ready, and what's next
uv run dokimos vm setup           # host only: download the Core Bundle + arm AMFI
uv run dokimos vm create          # provision host → create → boot
```

- **`vm setup`** (host only, no machine): downloads and verifies the Core Bundle
  (`VPhone.bundle`, `Lakr233/vphone-cli` 2.19.0), then arms the `vphone-vm` AMFI
  admission with the bundle's own `vphone-escalator allow`. The extracted bundle
  carries no quarantine attribute, so Gatekeeper does not gate it — no `spctl`
  exception and no Developer-Tools grant; AMFI is the gate.
- **`vm create`** runs those tiers, then builds the machine through `vphone-cli`
  (`template find → build → DFU restore → CFW → clone → first boot`) and boots
  it. Its long output is a BuildKit-style live view (`--verbose` prints the stage
  markers plainly, `--quiet` keeps only the list; both degrade when piped).
- **Guest floor: iOS 27.2 (24B119) + cloudOS 27.2 (24B115)**. They move together:
  the matching cloudOS 27.2 guest kernel reads iOS 27.2's LZ4 (decmpfs type-16)
  files; an older cloudOS (kernel 26.4) cannot.
- **SIP + Research Guests** (a Recovery-OS setting) are the only host settings
  yours to configure; arming AMFI asks for your `sudo` password interactively.
  AMFI admission is an in-memory `amfid` patch lost on reboot, so every boot
  re-arms first and a still-blocked arm is a diagnosis, never a silent pass.
  `vm status` names whichever is unmet and the exact fix, and re-arms too
  (`--no-verify` keeps it read-only). `vm create` is idempotent.

## Run with a VM

```sh
uv run dokimos run --vm <machine> app.ipa     # assess on a vphone 2.x machine
uv run dokimos run --static-only app.ipa      # no VM
```

Dokimos installs the IPA over the vphoned API (host re-sign + `apps.install`),
drives it element-gated, and reads the container, keychain and network for the
checks. `--clean` deletes the machine after success (default: keep it).

If `golden_name` names an absent machine, Dokimos creates it from the pinned
iOS 27.2 / cloudOS 27.2 sources first (a cached template clones in seconds).

Proxy observations cover the 2.x drive window; app attribution requires review.
Dokimos leaves its capture proxy (`mitmdump`) running so you can attach; stop it
with `uv run dokimos mitm stop`.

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
