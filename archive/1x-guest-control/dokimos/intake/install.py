"""Two install routes on the jb variant: TrollStore preferred
(signature preserved via CoreTrust), ldid re-sign as fallback.
"""

from __future__ import annotations

import plistlib
import re
import tempfile
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from dokimos.env.screen import PANEL_FALLBACK
from dokimos.env.ssh import ReconnectingSsh

TROLLSTORE_INSTALL = "apple-magnifier://install?url={url}"
TROLLSTORE_HELPER = "/var/jb/Applications/TrollStoreLite.app/trollstorehelper"


@dataclass(frozen=True)
class InstallResult:
    ok: bool
    route: str
    detail: str
    container_path: str | None = None


def verify_container(ssh: Any, bundle_id: str, timeout: float = 180.0) -> str | None:
    """Poll the guest app registry for the bundle’s installation path."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        path = registered_app_path(ssh, bundle_id, best_effort=False)
        if path is not None:
            return path
        time.sleep(3.0)
    return None


class _OneFileServer:
    """Serves one file on <bind_host>:<ephemeral> so the guest can fetch the IPA.

    bind_host is the host's NAT-facing address — binding the wildcard would
    serve the IPA-under-test LAN-wide for the whole install window.
    """

    def __init__(self, file_path: Path, bind_host: str) -> None:
        handler = _handler_for(file_path)
        self._httpd = ThreadingHTTPServer((bind_host, 0), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _OneFileServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _handler_for(file_path: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: Any) -> None:
            pass

    return Handler


# TrollStore's install sheet renders its system Install button at this
# fractional position (verified on TrollStore Lite 2.1, 1290x2796). The sheet
# has no runtime handle to query, so the tap is blind — the guest registry is
# the oracle, checked after each tap.
_SHEET_BUTTON = (0.744, 0.901)
_SHEET_TAPS = 6
_SHEET_TAP_INTERVAL = 2.0


def _tap_trollstore_install(sock: Any, ssh: Any = None, bundle_id: str | None = None) -> None:
    """Tap TrollStore’s install sheet at its known button — no screenshot.

    The sheet has no handle to query, so this is a blind, self-verifying tap: it
    stops early once the registry shows the app installed. The caller still runs
    `verify_container` to let the install settle. A tap sent before the sheet is
    up lands on SpringBoard (the app under test is not launched yet).
    """
    if sock is None:
        return
    width, height = PANEL_FALLBACK
    x, y = int(_SHEET_BUTTON[0] * width), int(_SHEET_BUTTON[1] * height)
    for _ in range(_SHEET_TAPS):
        sock.tap(x, y)
        time.sleep(_SHEET_TAP_INTERVAL)
        if (
            ssh is not None
            and bundle_id is not None
            and registered_app_path(ssh, bundle_id) is not None
        ):
            return


def _trollstore_install(
    ssh: Any, ipa_path: Path, host_nat_ip: str, bundle_id: str, sock: Any = None
) -> InstallResult:
    # Try the root helper before the dialog-based install.
    remote_ipa = f"/tmp/{ipa_path.name}"
    ssh.put_file(ipa_path, remote_ipa)
    rc, out, err = ssh.run(f"{TROLLSTORE_HELPER} install {remote_ipa}", timeout=300)
    if rc == 0:
        container = verify_container(ssh, bundle_id, timeout=60)
        if container is not None:
            return InstallResult(
                True, "trollstore", "installed via trollstorehelper (rc 0)", container
            )
    helper_missing = rc != 0 and ("not found" in err or "No such file" in err)

    # FALLBACK: URL scheme + socket tap on the confirmation sheet.
    with _OneFileServer(ipa_path, host_nat_ip) as server:
        url = f"http://{host_nat_ip}:{server.port}/{ipa_path.name}"
        rc, _, err = ssh.run(f"uiopen '{TROLLSTORE_INSTALL.format(url=url)}'", timeout=30)
        if rc != 0:
            return InstallResult(
                False,
                "trollstore",
                f"trollstorehelper rc={rc}: {err.strip()[:150]} | uiopen failed "
                f"(rc={rc}) — helper missing: {helper_missing}",
            )
        _tap_trollstore_install(sock, ssh, bundle_id)
        container = verify_container(ssh, bundle_id)
        if container is None:
            return InstallResult(
                False,
                "trollstore",
                "TrollStore did not install within timeout — helper route failed "
                f"(rc={rc}) and the URL-scheme sheet tap did not confirm. Needs a "
                "WINDOWED launch for the tap fallback; the helper binary lives at "
                f"{TROLLSTORE_HELPER} (root).",
            )
        return InstallResult(True, "trollstore", f"installed via URL scheme ({url})", container)


def _ldid_install(ssh: Any, ipa_path: Path, bundle_id: str) -> InstallResult:
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        with zipfile.ZipFile(ipa_path) as zf:
            app_name = sorted(
                n.split("/")[1]
                for n in zf.namelist()
                if n.startswith("Payload/") and n.count("/") >= 2
            )[0]
            zf.extractall(staging)
        app_dir = staging / "Payload" / app_name
        info = plistlib.loads((app_dir / "Info.plist").read_bytes())
        executable = str(info["CFBundleExecutable"])
        remote_dir = f"/var/containers/Bundle/Application/{uuid.uuid4().hex[:8]}"
        ssh.put_directory(app_dir, f"{remote_dir}/{app_name}")
        rc, _, err = ssh.run(f"ldid -S '{remote_dir}/{app_name}/{executable}'", timeout=120)
        if rc != 0:
            return InstallResult(False, "ldid", f"ldid failed: {err.strip()[:200]}")
        rc, _, err = ssh.run(f"uicache -p '{remote_dir}/{app_name}'", timeout=120)
        if rc != 0:
            return InstallResult(
                False,
                "ldid",
                f"uicache failed (rc={rc}): {err.strip()[:200]}. "
                "uicache ships with TrollStore on jb variants.",
            )
        container = verify_container(ssh, bundle_id)
        if container is None:
            return InstallResult(False, "ldid", "uicache returned 0 but bundle not found")
        return InstallResult(True, "ldid", f"installed + re-signed at {remote_dir}", container)


def _registration_probe(ssh: Any, command: str, *, best_effort: bool = True) -> list[str]:
    if best_effort:
        # Optional checks fall back without triggering guest rediscovery.
        try:
            run = ssh.run_once if isinstance(ssh, ReconnectingSsh) else ssh.run
            rc, out, _ = run(command, 5)
        except Exception:  # noqa: BLE001 — use the normal path if the probe fails
            return []
    else:
        rc, out, _ = ssh.run(command, timeout=15)
    return out.splitlines() if rc == 0 else []


def _exact_registration(rows: list[str], bundle_id: str) -> str | None:
    for row in rows:
        registered_id, separator, path = row.partition(":")
        if separator and registered_id.strip() == bundle_id and path.strip():
            return path.strip()
    return None


def registered_app_path(ssh: Any, bundle_id: str, *, best_effort: bool = True) -> str | None:
    """Get the exact bundle entry. Required checks use normal SSH recovery."""
    rows = _registration_probe(ssh, "uicache -l", best_effort=best_effort)
    return _exact_registration(rows, bundle_id)


def _settled_registration_confirmed(ssh: Any, bundle_id: str) -> bool:
    # Query the guest clock and registry in one request.
    rows = _registration_probe(ssh, "sysctl -n kern.boottime && date +%s && uicache -l")
    if len(rows) < 3:
        return False
    boot = re.match(r"\{\s*sec\s*=\s*([0-9]{1,12})\s*,", rows[0])
    now = re.fullmatch(r"[0-9]{1,12}", rows[1].strip())
    if not boot or not now or int(boot[1]) <= 0 or int(now[0]) - int(boot[1]) < 8 * 60:
        return False
    return _exact_registration(rows[2:], bundle_id) is not None


def install_ipa(
    route: str,
    ssh: Any,
    ipa_path: Path,
    bundle_id: str,
    host_nat_ip: str,
    sock: Any = None,
    *,
    eviction_guard: float = 90.0,
    reused_vm: bool = False,
) -> InstallResult:
    """Install the IPA and recheck registration after the post-boot wait. A settled reused VM can
    skip that wait after a successful TrollStore install and fresh registration check.
    """

    def _attempt() -> InstallResult:
        if route in {"trollstore", "auto"}:
            result = _trollstore_install(ssh, ipa_path, host_nat_ip, bundle_id, sock=sock)
            if result.ok or route == "trollstore":
                return result
        if route in {"ldid", "auto"}:
            return _ldid_install(ssh, ipa_path, bundle_id)
        raise ValueError(f"unknown install route {route!r}")

    result = _attempt()
    if not result.ok or eviction_guard <= 0:
        return result
    if (
        reused_vm
        and result.route == "trollstore"
        and _settled_registration_confirmed(ssh, bundle_id)
    ):
        return result
    time.sleep(eviction_guard)
    for attempt in (2, 3):
        if verify_container(ssh, bundle_id, timeout=60) is not None:
            return result  # registration survived the reconciliation window
        result = _attempt()
        if not result.ok:
            return result
        result = InstallResult(
            True,
            result.route,
            f"{result.detail} (reinstall {attempt}: prior registration evicted)",
            result.container_path,
        )
        time.sleep(eviction_guard)
    if verify_container(ssh, bundle_id, timeout=60) is None:
        return InstallResult(
            False,
            result.route,
            "app registration did not survive the post-boot reconciliation window after 3 installs",
        )
    return result
