"""A typed wrapper over one Core Bundle's ``vphone-cli``.

Every create stage is one method, so ``create.py`` composes argv-free and the tests assert
the exact argument vectors. ``--library-root`` is appended to every machine command.
"""

from __future__ import annotations

import json
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dokimos.env.vphone2.bundle import bundle_executable
from dokimos.env.vphone2.errors import TransportError, Vphone2Error
from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

if TYPE_CHECKING:
    from dokimos.env.vphone2.machine import Machine

#: Range connections each IPSW downloads over during `fw prepare` (vphone's own
#: default is 4). The download is the slowest single step on a cold cache.
DOWNLOAD_CONNECTIONS = 8

#: Languages the template's `standard` trim keeps. It keys the template
#: (`standard/1/en`), so `template find` and `template trim` must agree or find
#: never matches a template we built and every run rebuilds instead of cloning.
TEMPLATE_LANGUAGES = "en"


class VphoneCLI:
    def __init__(
        self,
        bundle: Path,
        *,
        library_root: Path,
        runner: CommandRunner | None = None,
        timeout: float = 60.0,
        on_line: Callable[[str], None] | None = None,
        download_connections: int = DOWNLOAD_CONNECTIONS,
    ) -> None:
        self._bundle = bundle
        self._binary = bundle_executable(bundle, "vphone-cli")
        self._library_root = str(library_root)
        self._runner = runner or LocalCommandRunner()
        self._timeout = timeout
        self._on_line = on_line
        self._download_connections = download_connections

    @property
    def binary(self) -> Path:
        return self._binary

    def set_line_sink(self, on_line: Callable[[str], None] | None) -> None:
        """Route each command's output line here as it runs (for the live tail).

        With a sink set, commands run through a streaming `Popen` and their
        merged stdout/stderr is fed line by line; without one they are captured
        as before, which is what most tests exercise.
        """
        self._on_line = on_line

    # -- plumbing --------------------------------------------------------

    def _lib(self) -> list[str]:
        return ["--library-root", self._library_root]

    def run(self, args: list[str], *, timeout: float | None = None) -> CommandResult:
        return self._execute([str(self._binary), *args], timeout)

    def _sudo(self, args: list[str], *, timeout: float | None = None) -> CommandResult:
        return self._execute(["sudo", str(self._binary), *args], timeout)

    def _execute(self, argv: list[str], timeout: float | None) -> CommandResult:
        limit = timeout if timeout is not None else self._timeout
        if self._on_line is None:
            return self._runner.run(argv, limit)
        return self._stream(argv, limit)

    def _stream(self, argv: list[str], timeout: float) -> CommandResult:
        """Run `argv` piping output through the sink, returning a CommandResult.

        stdout and stderr are merged (as the console sees them); the captured
        text is the merged lines, so `_checked`'s diagnosis and `json`'s stdout
        read still work. A `sudo` child keeps the controlling terminal, so its
        password prompt still reaches the user via /dev/tty.
        """
        sink = self._on_line
        assert sink is not None
        sink("$ " + " ".join(argv))
        proc = subprocess.Popen(  # noqa: S603 — a fixed bundle binary / sudo
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        lines: list[str] = []
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                line = raw.rstrip("\n")
                lines.append(line)
                sink(line)
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise TimeoutError(f"timed out after {timeout}s: {argv}") from None
        return CommandResult(argv, proc.returncode, "\n".join(lines), "")

    def _checked(
        self, args: list[str], *, sudo: bool = False, timeout: float | None = None
    ) -> CommandResult:
        """Run a stage command, raising `Vphone2Error` on a non-zero exit."""
        res = self._sudo(args, timeout=timeout) if sudo else self.run(args, timeout=timeout)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()[:300] or f"exit {res.returncode}"
            raise Vphone2Error(f"vphone-cli {args[0]} failed: {detail}", diagnosis=detail)
        return res

    def json(self, args: list[str]) -> Any:
        # JSON parsing needs a clean stdout: run captured, not through the sink.
        sink, self._on_line = self._on_line, None
        try:
            res = self._checked(args)
        finally:
            self._on_line = sink
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise Vphone2Error(
                "vphone-cli returned unreadable JSON", diagnosis=res.stdout[:300]
            ) from exc

    # -- machines --------------------------------------------------------

    def vm_list(self) -> list[Machine]:
        from dokimos.env.vphone2.machine import parse_machine

        data = self.json(["vm", "list", "--json", *self._lib()])
        root = Path(self._library_root)
        return [parse_machine(item, root=root) for item in data]

    def machine(self, name: str) -> Machine | None:
        return next((m for m in self.vm_list() if m.name == name), None)

    def host_preflight(self, *, quiet: bool = False) -> CommandResult:
        args = ["host", "preflight"] + (["--quiet"] if quiet else [])
        return self.run(args)

    # -- stages ----------------------------------------------------------

    def template_find(
        self,
        *,
        iphone_source: str,
        cloudos_source: str,
        preset: str,
        disk: int,
        device: str | None = None,
        languages: str = TEMPLATE_LANGUAGES,
    ) -> dict:
        args = [
            "vm",
            "template",
            "find",
            "--json",
            "--iphone-source",
            iphone_source,
            "--cloudos-source",
            cloudos_source,
        ]
        if device:
            args += ["--device", device]
        # `--keep-languages` must match `template_trim`'s, or the key differs
        # (`standard/1/en` vs vphone's default `standard/1/en,zh,zh-Hans`) and
        # find never sees the template we just built.
        args += [
            "--preset",
            preset,
            "--keep-languages",
            languages,
            "--disk-size",
            str(disk),
            *self._lib(),
        ]
        return self.json(args)

    def vm_new(self, name: str, *, cpu: int, memory: int, disk: int) -> CommandResult:
        return self._checked(
            [
                "vm",
                "new",
                name,
                "--cpu",
                str(cpu),
                "--memory",
                str(memory),
                "--disk-size",
                str(disk),
                *self._lib(),
            ]
        )

    def fw_prepare(
        self,
        name: str,
        *,
        iphone_source: str,
        cloudos_source: str,
        device: str | None = None,
        connections: int | None = None,
    ) -> CommandResult:
        connections = self._download_connections if connections is None else connections
        args = [
            "fw",
            "prepare",
            name,
            "--iphone-source",
            iphone_source,
            "--cloudos-source",
            cloudos_source,
            # The IPSW download is the slowest single step on a cold cache;
            # vphone's default is 4.
            "--download-connections",
            str(connections),
        ]
        if device:
            args += ["--device", device]
        return self._checked([*args, *self._lib()], timeout=3600.0)

    def fw_kernelcache(self, name: str) -> CommandResult:
        return self._checked(["fw", "kernelcache", name, *self._lib()], timeout=900.0)

    def fw_patch(self, name: str, *, preset: str | None = None) -> CommandResult:
        args = ["fw", "patch", name]
        if preset is not None:
            # An explicit --preset wins and is *remembered*, so `template adopt`
            # keys the template on the preset we asked for. Without it a
            # non-standard request builds `standard`, adopt keys `standard`, and
            # `template find` never matches — rebuilding on every run.
            args += ["--preset", preset]
        return self._checked([*args, *self._lib()], timeout=1800.0)

    def vm_launch_dfu(self, name: str, *, log_path: Path) -> subprocess.Popen:
        """Start ``vm launch --dfu`` in its own session.

        The DFU boot holds the guest open until the machine is stopped, so a
        synchronous run would block forever (and time out) — the restore flow
        starts it detached, then stops the machine after ``restore``.
        """
        return self._launch_detached(["vm", "launch", name, "--dfu"], log_path)

    def vm_launch_detached(self, name: str, *, log_path: Path) -> subprocess.Popen:
        """Start `vm launch` in its own session so a wait-for-guest can poll it."""
        return self._launch_detached(["vm", "launch", name], log_path)

    def _launch_detached(self, args: list[str], log_path: Path) -> subprocess.Popen:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        argv = [str(self._binary), *args, *self._lib()]
        if self._on_line is None:
            handle = log_path.open("wb")
            return subprocess.Popen(  # noqa: S603 — a fixed bundle binary
                argv, stdout=handle, stderr=subprocess.STDOUT, start_new_session=True
            )
        sink = self._on_line
        sink("$ " + " ".join(argv))
        proc = subprocess.Popen(  # noqa: S603 — a fixed bundle binary
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        log = log_path.open("w", encoding="utf-8")

        def pump() -> None:
            assert proc.stdout is not None
            for raw in proc.stdout:
                log.write(raw)
                log.flush()
                sink(raw.rstrip("\n"))
            log.close()

        threading.Thread(target=pump, daemon=True).start()
        return proc

    def recovery_probe(self, ecid: str) -> CommandResult:
        return self.run(["recovery-probe", "--ecid", ecid, "--timeout", "2"])

    def restore(self, name: str) -> CommandResult:
        return self._checked(["restore", name, *self._lib()], timeout=1800.0)

    def vm_stop(self, name: str) -> CommandResult:
        return self._checked(["vm", "stop", name, "--timeout", "20", *self._lib()])

    def cfw_install(self, name: str) -> CommandResult:
        return self._checked(
            ["cfw", "install", name, *self._lib(), "--keep-artifacts"], sudo=True, timeout=1800.0
        )

    def template_trim(
        self, name: str, *, tier: str = "standard", languages: str = TEMPLATE_LANGUAGES
    ) -> CommandResult:
        return self._checked(
            [
                "vm",
                "template",
                "trim",
                name,
                "--tier",
                tier,
                "--keep-languages",
                languages,
                *self._lib(),
            ],
            timeout=900.0,
        )

    def template_setup(self, name: str) -> CommandResult:
        return self._checked(
            ["vm", "template", "setup", name, "--strict", *self._lib()], timeout=1800.0
        )

    def template_adopt(self, name: str, *, iphone_source: str, cloudos_source: str) -> dict:
        return self.json(
            [
                "vm",
                "template",
                "adopt",
                name,
                "--json",
                "--iphone-source",
                iphone_source,
                "--cloudos-source",
                cloudos_source,
                *self._lib(),
            ]
        )

    def vm_create_from_template(
        self, name: str, *, template: str, cpu: int, memory: int, network: str
    ) -> CommandResult:
        return self._checked(
            [
                "vm",
                "create",
                name,
                "--template",
                template,
                "--skip-first-boot",
                "--cpu",
                str(cpu),
                "--memory",
                str(memory),
                "--network",
                network,
                *self._lib(),
            ],
            timeout=900.0,
        )

    def vm_delete(self, name: str) -> CommandResult:
        return self._checked(["vm", "delete", name, "--force", *self._lib()])

    # -- guest files -----------------------------------------------------

    def guest_push(
        self,
        name: str,
        local: Path,
        remote: str,
        *,
        mode: str | None = None,
        timeout: float = 600.0,
    ) -> None:
        """Copy a host file to a running machine over its ``vphone.sock``.

        Uses the socket's ``push`` verb, which streams the bytes through
        vphoned's ``PUT /v1/files/content`` in 64 KiB chunks — any size. The
        guest's ``files.write`` RPC cannot: its base64 content is one frame, and
        vphoned caps a frame at ~1 MiB, so a real IPA (tens of MB) is truncated
        (768 KB already fails, "invalid JSON"). ``mode`` (e.g. ``"755"``) chmods
        the target.

        The socket timeout defaults to 600s (the old launchpad push's bound). On
        failure the diagnosis names the size/timeout rather than the generic
        "socket only exists while the machine runs".
        """
        from dokimos.env.vphone2.machine import socket_path
        from dokimos.env.vphone2.rpc import VphonedRPC

        local = Path(local)
        size = local.stat().st_size
        request: dict[str, Any] = {"t": "push", "local": str(local), "path": remote}
        if mode is not None:
            request["mode"] = mode
        rpc = VphonedRPC(socket_path(Path(self._library_root), name), timeout=timeout)
        try:
            rpc.send(request)
        except TransportError as exc:
            raise TransportError(
                f"could not push {local} to {remote}",
                diagnosis=(
                    f"{size / (1 << 20):.1f} MB over {rpc.socket_path} did not finish within "
                    f"{timeout:g}s — the machine stopped, vphoned died, or the destination "
                    "path is unwritable."
                ),
            ) from exc

    def guest_pull(
        self,
        name: str,
        remote: str,
        local: Path,
        *,
        timeout: float = 600.0,
    ) -> None:
        """Copy a guest file to the host over its ``vphone.sock``.

        The socket's ``pull`` verb streams through vphoned's
        ``GET /v1/files/content`` — any size (the mirror of :meth:`guest_push`).
        """
        from dokimos.env.vphone2.machine import socket_path
        from dokimos.env.vphone2.rpc import VphonedRPC

        rpc = VphonedRPC(socket_path(Path(self._library_root), name), timeout=timeout)
        try:
            rpc.send({"t": "pull", "path": remote, "local": str(Path(local))})
        except TransportError as exc:
            raise TransportError(
                f"could not pull {remote} to {local}",
                diagnosis=f"over {rpc.socket_path}: {exc.diagnosis or exc}",
            ) from exc
