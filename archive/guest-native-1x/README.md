# Guest supervisor (native)

The in-guest half of the ground-truth guest-control layer
(`docs/foundations/target-architecture.md`, §2–§4, §14). Two artifacts:

- **`dokimos-guestd`** — a resident **root** daemon that owns a launched
  target's lifecycle, lock/foreground observation, the event ring, and the
  framed-JSON control socket the host client talks to.
- **`dokimos-agent.dylib`** — the per-app agent, injected at launch via
  `DYLD_INSERT_LIBRARIES`; it runs from a constructor **before `main`** and
  pushes events back to the daemon.

Build (host, arm64 iOS SDK):

```sh
./guest/build.sh          # -> guest/build/dokimos-guestd, dokimos-agent.dylib,
                          #    and re.dokimos.guestd_<ver>_iphoneos-arm64.deb
./guest/build-deb.sh      # just the .deb (binaries must already be built)
```

Both binaries are **ad-hoc signed** (mandatory; an unsigned dylib fails `dlopen`
with *"no cdhash, completely unsigned"*). The host installs and drives them
through `dokimos/guest/supervisor.py` + `dokimos/guest/client.py`.

## Two ways to provision

- **Golden-image bake (production, recommended).** `guest/build.sh` emits a
  rootless `.deb`; `dokimos env ensure` stages it into `~/.vphone/debs`, which
  vphone-cli dpkg-installs on the golden VM's **first boot**. Every clone then
  boots with the supervisor already **root + resident** — no SSH install, no
  `launchctl`, and `supervisor.start()` is a no-op (`"already"`). This is the
  path that sidesteps the launchd-session restriction below.
- **Runtime install (dev / non-golden VMs).** `supervisor.install()` pushes the
  binaries + plist over SSH and `start()` launches the daemon detached.

Baking is a **pin change** (see `docs/foundations/image-bake.md`): the golden is
rebuilt (`dokimos env clean --include-golden && dokimos env ensure`) and the
fixture re-verified.

## Design

| piece | file | notes |
|---|---|---|
| wire framing | `supervisor/daemon.mm` | 4-byte big-endian length + JSON, matching `dokimos/guest/protocol.py` |
| handshake | `daemon.mm` | token (from a file the host writes) + protocol version |
| ring | `daemon.mm` | `render_commit` coalesces; everything else never drops; `dropped(n)` on overflow |
| lifecycle | `daemon.mm` | the daemon `posix_spawn`s the target; `waitpid` gives started/exited as events (no `ps` poll) |
| lock | `main.mm` | `com.apple.springboard.lockstate` Darwin notification |
| gated launch | `daemon.mm` | `posix_spawn` + `POSIX_SPAWN_START_SUSPENDED` + `DYLD_INSERT_LIBRARIES` + `SIGCONT` |

Verification happens **host-side**: the guest only actuates and emits events; the
predicate DSL keeps exactly one evaluator (Python).

## Verified constraints on the VM (iOS 26, rootless `/var/jb`)

- **`launchctl` cannot add a system daemon from an SSH session.** Both
  `launchctl bootstrap system` and `launchctl load -w` fail with
  *"Service cannot load in requested session"*. The shipped LaunchDaemon
  (`launchd/re.dokimos.guestd.plist`) is provisioned for **boot persistence**
  (the jailbreak bootstrap loads `/var/jb/Library/LaunchDaemons` at boot);
  `supervisor.start()` launches the daemon **detached** for the live session.
- **A plist must not be group/world-writable**, or `bootstrap` fails with
  *"Path had bad ownership/permissions"* — `install()` `chmod 644`s it.
- **Bound ports can be orphaned** by an unclean kill: a `LISTEN` socket with no
  visible owner that a re-bind cannot reclaim. `install()` writes a **pidfile**
  (used by `stop()`), and `start()` waits for the port to free before binding.
- No jailbreak hook library is present (no ElleKit/Substrate/libhooker), so
  ObjC-method hooking is the runtime and C-inline hooks (CA commit) will use
  Frida's gum or a shipped trampoline at M3.
