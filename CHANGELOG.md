# Changelog

Notable changes. Entries below v1.0.0 were reconstructed from the git history on
the road to 1.0; the parenthesised hash is that version's commit (its tag).

## Unreleased

- **Dropped the `vphone-launchpad-cli` dependency.** `dokimos vm create` /
  `dokimos vm status` drive the Core Bundle's `vphone-cli` directly: **tier 1**
  downloads and sha256-verifies `VPhone.bundle` (`Lakr233/vphone-cli` 2.19.0)
  when it is missing, and **tier 2** grants the `vphone-vm` AMFI admission with
  the bundle's own `vphone-escalator allow`. No launchpad app, no Host Setup, and
  no Developer-Tools grant: extraction drops the quarantine xattr, so Gatekeeper
  does not gate the bundle — AMFI does. Each tier is verified (a still-blocked arm
  is a diagnosis, not a pass) or returns the exact fix; `vm create` is idempotent,
  and only SIP/Research Guests (Recovery) stay manual — arming AMFI also prompts
  for your `sudo` password.
- `dokimos vm setup`: run the host tiers only (Core Bundle + AMFI, no machine) —
  hand a provisioned host over before `dokimos vm create`.
- Missing-Core-Bundle guidance: `vm status`/`preflight` point at `dokimos vm
  setup`, and `run --vm` / `decrypt` abort with "the vphone Core Bundle is not
  installed; run `dokimos vm setup`" instead of a bare `FileNotFoundError`.
- Every guest boot re-arms the `vphone-vm` AMFI allowlist **immediately before
  it** (its admission is an in-memory `amfid` patch lost on reboot): the create
  pipeline's DFU restore retries a launch once if AMFI still refuses, while the
  first boot and the lifecycle boots (`vm create`/`dokimos run --vm`/`decrypt`)
  are armed once. A still-blocked arm raises a diagnosis, never a silent pass;
  `vm setup` and `vm status` arm it too (`vm status` shows a `host verify` row;
  `--no-verify` keeps it read-only), so an installed bundle can no longer leave a
  create blocked with "AMFI blocked vphone-vm".
- Pinned the guest floor to **iOS 27.2 (24B119) + cloudOS 27.2 (24B115)** as the
  built-in `iphone_source`/`cloudos_source` defaults (previously unset, which
  fell back to a mismatched cloudOS). The pairing moves together: cloudOS 27.2's
  matching guest kernel reads iOS 27.2's LZ4 (decmpfs type-16) files; an older
  cloudOS cannot.
- `dokimos vm create` renders the long create pipeline as a BuildKit-style live
  view — the whole stage list (`find template` → … → `first boot`) ticked off as
  it runs from the pipeline's `# stage …` markers, over a fixed 6-line log tail in
  a muted grey, redrawn in place — instead of flooding the terminal. `--verbose`
  prints each stage marker plainly (no live window), `--quiet` keeps only the
  stage list, and both fall back to plain output when piped. The view shows the
  stage markers, not `vphone-cli`'s raw output. Preview it with
  `uv run python scripts/demo_stages.py`.
- The preflight Local Network Privacy advisory no longer degrades the host on the
  normal path. Dokimos never dials the guest unless Frida deep mode is on (the
  control plane is a UNIX socket and the proxy capture is guest→host), so the
  probe now passes when root, when launched from Terminal/SSH, or when the
  subnet exemption is set — and warns only when Frida deep mode would genuinely
  be blocked.
- Prettier `dokimos preflight` and `dokimos vm status` output: aligned, grouped
  rows with ✓/✗/!/? glyphs and colour on an interactive terminal, falling back to
  plain `OK`/`FAIL`/`WARN` words (no ANSI) when piped, under `NO_COLOR`, or on a
  `dumb` terminal. `vm create` uses the same rows.
- The SIP preflight keys on the `Debugging Restrictions:` line from `csrutil
  status` rather than any occurrence of "disabled" — `Apple Internal: disabled`
  is present even on a locked-down host, so the old check passed a machine that
  did not meet the floor. The Option A state (`csrutil enable --without debug`)
  now reads "debugging restrictions disabled (the vphone floor)" instead of
  echoing macOS's "unknown (Custom Configuration)".
- The preflight rows check the 2.x surface directly — the Core Bundle and the
  `vphone-escalator` AMFI grant — with no launchpad row, and an unset
  `kern.bootargs` reads `(none)` rather than `''`.

## v1.0.0 — 2026-12-10

Re-based guest control on **vphone 2.x** (`VPhone.bundle` + `vphoned` +
`vphone-launchpad-cli`) and retired the 1.x sense/Frida/SSH stack.

- **Breaking:** `control=2x` is the only guest-control substrate; the 1.x stack
  is removed. The validated floor is vphone-launchpad 2.19.x, iOS 27.2 (24B119),
  iPhone17,3. `apps.install` (host re-sign) replaces the old install routes;
  `paramiko` is no longer a dependency.
- New runtime checks — data-at-rest: `sensitive-logging`, `pasteboard-leakage`,
  `background-snapshot`; interfaces: `url-scheme-fuzz` (delivery is opt-in,
  because the guest's self-scheme confirmation cannot be dismissed).
- Opt-in Frida deep mode (`frida_deep`): pre-TLS request capture, keychain
  operations, a TLS-trust bypass, and a time-bounded memory secret scan — every
  step is bounded so a wedged frida-server degrades instead of hanging.
- `hardcoded-secrets` scoped to app-owned code (vendored SDKs and the Swift
  runtime are skipped) with a new credential-literal tier.
- Proxy chaining to an upstream proxy (Burp); `dokimos decrypt` FairPlay-decrypts
  an installed app's main binary.
- The environment manifest records the guest OS/UDID/transport, and
  `traffic_verified` reflects the observed drive flows.
- The retired 1.x stack and other dead code were deleted from the tree.

## v0.3.3 — 2026-12-09 (2c8c36c7)

Golden-image provisioning, so every clone boots into a known state. The bake path
now carries several rootless `.deb` packages, and a shipped `dokimos-pref` tool
merges determinism keys for the `mobile` user — skip Setup Assistant, reduce
motion/transparency, disable autocorrect. The merge writes **through `cfprefsd`**
(`CFPreferencesSetValue` + `Synchronize`) after a raw plist write proved inert,
since `cfprefsd` keeps its own copy that the OS actually reads (recorded: the
`ReduceTransparencyEnabled` key was fine, the write never reached the reader). It
adds a locked-lockscreen idle key and `launchctl disable`s the software-update
daemons, and it makes the golden self-verifying: a contract check fails
`env ensure` / `env verify` on a bad or drifted image instead of mid-assessment.

## v0.3.2 — 2026-12-09 (b21bda73)

Ground-truth guest control, milestone 2. The in-guest half: a native root
supervisor with a framed-JSON control socket (token + protocol handshake, an
event ring that coalesces render commits without dropping, and a gated launch —
`posix_spawn` + `POSIX_SPAWN_START_SUSPENDED` + `DYLD_INSERT_LIBRARIES` +
`SIGCONT`), plus an injected per-app agent that proves injection *before `main`*.
Baked into the golden as a rootless `.deb` (assembled in Python, since macOS has
no `dpkg-deb` and its `ar`/`bsdtar` need specific flags) so every clone boots with
the daemon resident and the host reaches it with no `start()` call.

## v0.3.1 — 2026-12-08 (1a95fcc4)

Ground-truth guest control, milestone 1 — the host spine, additive and VM-free:
an environment/target/dokimos fault taxonomy; the event vocabulary and
process/scene/tree snapshots; a predicate DSL (`event(...)`,
`snapshot(path) OP value`, `all_of`/`any_of`/`within`, windowed by `since`);
length-prefixed JSON framing with typed requests/responses/events; strict
verified actions; a `GuestAgent` protocol with a deterministic fake; and a replay
agent that folds a recorded stream into the host mirror for headless tests.

## v0.3.0 — 2026-12-08 (5f2c93a5)

Subscription-based guest state (push, not poll): a `GuestState` seam with the
existing request/response reads and a new Frida push stream. Under the stream the
drive gates on a readiness **event** (active + first non-empty labelled tree),
resolving the SwiftUI first-read race without a sleep, and takes its lock probe
from the stream. Readiness became a re-armed **level** rather than a one-shot
latch, so a navigation that empties the tree re-gates the next tap — and the
probe reads the accessibility-container walk that actually sees SwiftUI labels
(the chisel returns nil for it). Default stays `poll`; a stream falls back to
poll on a wedge, recorded, never an abort.

## v0.2.2 — 2026-12-08 (5d4ece96)

Hardened the 1.x drive. Frida-driven input steps (`send-action` / `call` /
`discover`) can read and fire an app's own target-action pairs regardless of
labels — needed for the DVIA text-table + hamburger screen, which has neither
labelled buttons nor useful coordinates. Also: bar-button/`UIBarButtonItem` and
view-controller discovery, a session self-heal, attach-by-name reads that don't
depend on a flaky `frontmost()` result, SwiftUI labels read through the
accessibility tree (flipping the automation flag and walking
`accessibilityElements`), converge/tap decisions taken from lock probes and the
panel size instead of the framebuffer, and a widened foreground gate so a
label-driven plan's first tap can't land on the lock screen.

## v0.2.1 — 2026-12-05 (4239c899)

Auto-relay guest access over Apple ssh when host Local Network Privacy blocks
direct dialing. A `GuestTransport` keeps the guest's real IP separate from the
dial address and, under `transport = auto`, falls back to an Apple `ssh -L`
loopback tunnel **only** on the distinctive `EHOSTUNREACH`; a shipped askpass
helper feeds the credential. A relayed run is visible in `network/transport.txt`
and the manifest, and timeouts/refusals are never masked by a relay.

## v0.2.0 — 2026-12-05 (76982d26)

Decoupled app checks from the drive. `CAP_APP` now means "the app process was
verified running" and is granted even on a drive abort, so keychain / storage /
pinning / cleartext run against the pre-abort state (each with a caveat) instead
of skipping; a new `CAP_DRIVE` records a completed UI drive. `hardcoded-secrets`
now also scans text-ish bundle assets (JS/Hermes bundle, `.bundle`, `assets/`,
JSON, plists, strings) and reports two tiers — one finding per high-confidence
pattern, one aggregated finding for the entropy candidates. Preflight gained a
Local Network Privacy advisory.

## v0.1.6 — 2026-12-04 (afd6ef13)

Stabilized the Frida forwarding-socket test (rewritten to avoid the timing race),
and clarified the static-assessment docs and the MCP run status.

## v0.1.5 — 2026-12-04 (4157d0de)

Made the static assessment trustworthy: checks now report their execution and
input scope, static IPA inputs are validated, the ATS and code-signing
interpretations are corrected, and supported bundled Mach-O components are
inspected. Static-fixture imports were pinned to the fixture's own checkout.

## v0.1.4 — 2026-12-04 (0ea3ee38)

Restricted MCP VM capture to metadata collectors — the MCP `vm_*` tools could
previously pull arbitrary guest state; capture is now limited to the approved
metadata collectors, and the affected MASTG playbooks were retargeted.

## v0.1.3 — 2026-12-04 (e90b5f3a)

Report distinct proxy requests with drive-window scope: keep completed response
data and requests that never got a response, and label network findings and trust
evidence as **proxy observations during the VM drive** — the capture carries no
client or process identity, so app attribution is left for manual review.

## v0.1.2 — 2026-12-04 (26272171)

Harden cleanup and assessment evidence: protect active run stores from retention
pruning, verify the current proxy probe, preserve plist comparison evidence, and
serialize agent artifact and report writes.

## v0.1.1 — 2026-12-03 (f3054837)

Assessment cleanup: tighten setup and fixture verification, protect caller VMs
(reinstall on a fresh VM only when a drive retry owns the original clone, and
preserve each attempt's evidence), consolidate assessment inputs by reusing the
IPA provenance and static-analysis inputs, centralize run discovery, isolate
mitmproxy test startup, keep control traffic on loopback, and exercise failed
proxy responses via an upstream disconnect rather than a platform TCP timeout.

## v0.1.0 — 2026-12-02 13:17:12 EST (619f5d76)

- Static IPA assessment and optional Swift source scanning.
- VM-backed iOS assessments with evidence collection and findings mapped to
  OWASP MASVS and MASTG.
- Reusable VM templates for repeated assessments of the same IPA.
- An MCP server for launching assessments and inspecting results.

Start with the [static quickstart](README.md#static-quickstart) or see an
[example finding](examples/static-report.md). The validated VM setup is
vphone-cli 1.0.12, iOS 26.1 (23B85), iPhone17,3, and the `jb` variant.
[VM requirements](README.md#vm-requirements)
