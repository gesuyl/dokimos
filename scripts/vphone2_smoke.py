#!/usr/bin/env python
"""vphone 2.x substrate smoke test (also the pin-comparison harness).

Proves the 2.x control plane end to end on one machine and records the numbers
the repivot note cites: launch verification, element-gated waiting, verified
actuation, and the `ui.describe` context signal -- the evidence behind the
"do we still need a CA-commit converge?" decision.

    uv run python scripts/vphone2_smoke.py Papaya
    uv run python scripts/vphone2_smoke.py Kumquat --evidence-dir /tmp/v2-evidence
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from dokimos.env.vphone2 import (
    CliRpc,
    LaunchpadCLI,
    VphonedRPC,
    VphoneSession,
    machines_root,
    socket_path,
)

SETTINGS = "com.apple.Preferences"


def _transport(cli: LaunchpadCLI, machine_name: str) -> Any:
    machine = cli.machine(machine_name)
    known = machine.control_socket if machine else None
    sock = known or socket_path(machines_root(), machine_name)
    if sock.exists():
        return VphonedRPC(sock)
    return CliRpc(cli, machine_name)


def _first_clickable(session: VphoneSession) -> Any:
    for element in session.tree(limit=60, clickable_only=True):
        if element.label:
            return element
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("machine")
    parser.add_argument("--no-start", action="store_true", help="assume it is already running")
    parser.add_argument("--keep-running", action="store_true", help="do not stop it afterwards")
    parser.add_argument("--evidence-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    cli = LaunchpadCLI()
    status = cli.status()
    report: dict[str, Any] = {
        "machine": args.machine,
        "launchpad_ready": status.ready,
        "helper": status.helper,
        "steps": {},
    }

    machine = cli.machine(args.machine)
    if machine is None:
        print(f"no machine named {args.machine!r}", file=sys.stderr)
        return 2
    if not machine.running and not args.no_start:
        cli.vm_start(args.machine, wait=True, timeout=300)

    rpc = _transport(cli, args.machine)
    session = VphoneSession(rpc, name=args.machine)

    def step(name: str, fn: Any) -> Any:
        start = time.monotonic()
        try:
            value = fn()
            report["steps"][name] = {"ok": True, "secs": round(time.monotonic() - start, 3)}
            return value
        except Exception as exc:  # noqa: BLE001 - smoke test reports everything
            report["steps"][name] = {
                "ok": False,
                "secs": round(time.monotonic() - start, 3),
                "plane": getattr(exc, "plane", "?"),
                "error": f"{type(exc).__name__}: {exc}",
            }
            return None

    info = step("device.info", session.info)
    if isinstance(info, dict):
        report["ios"] = info.get("ios_version")
        report["ios_build"] = info.get("ios_build")
        report["model"] = info.get("model")
        report["jailbreak"] = info.get("jailbreak")

    step("unlock", lambda: cli.guest_unlock(args.machine))
    step("apps.launch", lambda: session.launch(SETTINGS))
    foreground = step("apps.foreground", session.foreground)
    if foreground is not None:
        report["foreground"] = {
            "bundle_id": foreground.bundle_id,
            "verified": foreground.verified,
            "source": foreground.source,
        }

    target = _first_clickable(session)
    if target is not None:
        report["target"] = target.label
        before = session.tree_digest()
        step("ui.wait(target)", lambda: session.wait(text=target.label, timeout_ms=8000))
        step("ui.tap_element(target)", lambda: session.tap_element(text=target.label))
        step("wait_stable", lambda: session.wait_stable(timeout_ms=2000, min_stable=2))
        after = session.tree_digest()
        # Digest-diff only: NOT proof the tap landed (see repivot-vphone-2x.md §9).
        report["tree_digest_changed"] = before != after

    describe = step("ui.describe", session.describe)
    if isinstance(describe, dict):
        report["describe"] = {
            "context_changed": describe.get("context_changed"),
            "element_count": (describe.get("elements") or {}).get("count"),
            "frontmost": (describe.get("frontmost") or {}).get("bundle_id"),
        }

    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
        shot = args.evidence_dir / f"{args.machine}-settings.png"
        step("screen.screenshot", lambda: session.screenshot(shot, max_dimension=600))
        report["screenshot"] = str(shot)

    step("bootstrap.inspect", lambda: session.call("bootstrap.inspect"))
    step("device.snapshot", session.snapshot)

    if not args.keep_running:
        cli.vm_stop(args.machine)

    report["ok"] = all(s.get("ok") for s in report["steps"].values())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
