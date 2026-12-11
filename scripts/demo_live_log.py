#!/usr/bin/env python3
"""Preview the ``dokimos vm create`` live renderer without building a VM.

Replays a trimmed real create log through the same ``LiveLog``. Run it in a
terminal to see the in-place window; pipe it to see the plain fallback.

    uv run python scripts/demo_live_log.py
"""

from __future__ import annotations

import sys
import time

from dokimos.host.live import LiveLog

SCRIPT = [
    "Core Bundle: 2.19.0",
    "firmware: iPhone17,3_27.2_24B119_Restore.ipsw + CloudOS",
    "$ vphone-cli vm template find --json --device iPhone17,3 --preset standard",
    '  { "building" : false, "id" : "b3f8db4030e3" }',
    "[!] Campo absent; entitlement patch skipped",
    "[.] DT blob: 73520 bytes",
    "[+] wrote .../devicetree.img4",
    "$ vphone-cli vm template trim template-4d24140e --tier standard",
    "  [trim] usr/standalone/update: removed 16 items, 363.8 MB",
    "  [trim] System/Library/LinguisticData: removed 57 items, 418.7 MB",
    "[+] removed 1.17 GB from the System volume",
    "$ vphone-cli vm template setup template-4d24140e --strict --accounts-off",
    "[setup] start the VM",
    "[setup] wait for vphoned",
    "[setup] settled after 88 s",
    "● template b3f8db4030e3 saved",
    "$ vphone-cli vm create Durian --template b3f8db4030e3 --skip-first-boot",
    "=== Clone from template b3f8db4030e3 ===",
    "[+] Durian cloned from template b3f8db4030e3 with a new identity",
    "$ vphone-cli vm launch Durian",
    "waiting for vphoned",
    "vphoned answered",
    "● Durian is ready.",
]


def main() -> None:
    live = LiveLog(sys.stderr, tail=6)
    for line in SCRIPT:
        live.feed(line)
        time.sleep(0.15)
    live.finish("  done — 27.2 template built · 7m02s")


if __name__ == "__main__":
    main()
