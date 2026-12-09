# Archive: the retired 1.x guest-control rework

**Nothing here is live code.** It is kept as the reference for what we learned,
per the repivot decision in `docs/foundations/repivot-vphone-2x.md`.

## Why it is retired

vphone **2.x** (`VPhone.bundle` + `vphoned` + `vphone-launchpad-cli`) now ships
the guest-control plane this rework re-implemented: `ui.tree`/`ui.describe`,
`apps.*` with `frontmost_verified`, `screen.screenshot` without a host window,
`settings.*`, `bootstrap.*`, `services.*`, `files.*`, `keychain.*` — **206
methods** over one socket. The rework was the right response to vphone
**1.0.12**, where the fork's audit found vphoned "gives NOTHING" and the pin was
only a temporary rollback from a broken 1.0.13.

## What is here

| Path | Origin | Notes |
|---|---|---|
| `dokimos-guest-1x/` | `dokimos/guest/` | host control client, protocol/codec, in-guest ring, supervisor setup, predicate DSL, replay harness |
| `guest-native-1x/` | `guest/` | native root supervisor + per-target agent (ObjC++), `.deb` packages (`re.dokimos.guestd`, `re.dokimos.config`), `dokimos-pref` |
| `dokimos-guest-1x-tests/` | `tests/guest/` | the unit tests for the above |

Provenance: the rework commits `1a95fcc` … `2c8c36c` on branch
`rearch-guest-agent` (host spine, host client + guest half, `.deb` bake, golden
contract, config knobs, cfprefsd fix). De-wired in the repivot:

- `dokimos/env/golden.py` no longer imports `dokimos.guest` (constants inlined);
  it is itself deprecated (the 1.x golden contract).
- `dokimos/env/provisioning.py` (1.x `.deb` drop-in) is deprecated in place.

## What is *not* retired

The **assessment product** (checks, evidence/report, SAST, MASTG, intake,
MCP, run store), the **fixture**, and the **operational knowledge** in
`docs/foundations/foundations.md` all stay. The predicate DSL
(`dokimos-guest-1x/predicate.py`) is transport-agnostic and is a candidate to
rescue into the product tree.

## Reviving it

It is ordinary Python/ObjC++; `git mv` it back and restore the two imports in
`dokimos/env/golden.py` (`PROTOCOL_VERSION`, `SUPERVISOR_PORT`). The native
package builds with the archived `guest-native-1x/build.sh`.
