#!/usr/bin/env python3
"""Preview the `dokimos vm create` live output — the real renderer.

Replays a synthetic 27.2 template build through :class:`StageLog` so you can
watch the in-place stage list + log tail without a seven-minute build.

    uv run python scripts/demo_stages.py          # animate
    uv run python scripts/demo_stages.py frame 14 # one static frame, no waiting
"""

from __future__ import annotations

import re
import sys
import time

from dokimos.host.live import StageLog

DIM = "\x1b[2m"
RESET = "\x1b[0m"
GREEN = "\x1b[32m"

# (delay, line) — the `# stage …` markers StageLog advances on (plus tool output
# that only joins the tail; `[CFW]`/`[cfw]` still advance, as in the real feed).
EVENTS: list[tuple[float, str]] = [
    (0.4, "# stage find template"),
    (0.4, "● no template yet (b3f8db4030e3); building one in template-89d6e582"),
    (0.4, "# stage create machine"),
    (0.4, "created /Users/nikita/.vphone/machines/template-89d6e582"),
    (0.4, "# stage prepare firmware"),
    (0.4, "$ vphone-cli fw prepare template-89d6e582 --iphone-source …"),
    (0.4, "[*] Extracting iPhone17,3 IPSW…"),
    (0.5, "# stage patch firmware"),
    (0.4, "$ vphone-cli fw kernelcache template-89d6e582"),
    (0.4, "$ vphone-cli fw patch template-89d6e582"),
    (0.4, "[+] 28 kernelcache patches applied"),
    (0.5, "[+] 13 LLB patches applied"),
    (0.6, "[CFW]AMFIIsCDHashInTrustCache: always allow + store flag"),
    (0.6, "# stage restore"),
    (0.5, "$ vphone-cli vm launch template-89d6e582 --dfu"),
    (2.5, "  dfu  vm restored; waiting for the guest"),
    (0.6, "# stage install CFW"),
    (0.6, "$ sudo vphone-cli cfw install template-89d6e582 --keep-artifacts"),
    (0.6, "[cfw] recorded variant jb, device iPhone99,11"),
    (0.6, "# stage trim template"),
    (0.5, "[trim] removed 1.17 GB from the System volume"),
    (0.6, "# stage setup template"),
    (0.5, "[setup] settled after 88 s"),
    (0.6, "# stage adopt template"),
    (0.4, "● template b3f8db4030e3 saved"),
    (0.6, "# stage clone machine"),
    (0.4, "=== Clone from template b3f8db4030e3 ==="),
    (0.6, "# stage first boot"),
    (0.5, "vphoned answered"),
]


class _Capture:
    def __init__(self) -> None:
        self.parts: list[str] = []

    def isatty(self) -> bool:
        return True

    def write(self, text: str) -> None:
        self.parts.append(text)

    def flush(self) -> None:
        pass


def _header() -> None:
    sys.stderr.write(
        "dokimos vm create   dokimos-golden\n\n"
        f"  {GREEN}✓{RESET} bundle       bundle 2.19.0 at /Users/…/VPhone.bundle\n"
        f"  {GREEN}✓{RESET} host policy  host admitted; preflight passed\n"
        "creating machine dokimos-golden "
        "(template find -> build -> DFU restore -> CFW -> first boot)\n"
    )
    sys.stderr.flush()


def run() -> None:
    live = StageLog(sys.stderr)
    _header()
    for delay, line in EVENTS:
        time.sleep(delay)
        live.feed(line)
    live.finish(
        "  machine dokimos-golden is ready\n  next: dokimos run --vm dokimos-golden app.ipa"
    )


def frame(upto: int) -> str:
    live = StageLog(_Capture(), tick=10**9)  # no ticker thread needed
    for _, line in EVENTS[:upto]:
        live.feed(line)
    return re.sub(r"\x1b\[[0-9;]*m", "", f"  {DIM}…{RESET}\n" + "\n".join(live.frame()))


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "frame":
        print(frame(int(sys.argv[2]) if len(sys.argv) > 2 else 14))
        return
    run()


if __name__ == "__main__":
    main()
