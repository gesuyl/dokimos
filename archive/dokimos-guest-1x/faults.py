"""Fault taxonomy: every failure is exactly one of environment | target | dokimos."""

from __future__ import annotations

from enum import StrEnum


class Fault(StrEnum):
    """Who owns a failure. Never conflated (spec §0.3, §11)."""

    ENVIRONMENT = "environment"  # the VM / transport / tooling
    TARGET = "target"  # the app under test (crash, unreachable goal)
    DOKIMOS = "dokimos"  # a bug in this tool


class GuestError(Exception):
    """A classified failure. ``fault`` is the taxonomy class; ``diagnosis`` is what to do."""

    fault: Fault = Fault.DOKIMOS

    def __init__(self, message: str, *, diagnosis: str = "") -> None:
        super().__init__(message)
        self.diagnosis = diagnosis


class EnvironmentFault(GuestError):
    """The VM, the transport, or the tooling failed — not the app, not us."""

    fault = Fault.ENVIRONMENT


class TargetFault(GuestError):
    """The app under test failed or a goal is unreachable."""

    fault = Fault.TARGET


class DokimosFault(GuestError):
    """A bug in this tool."""

    fault = Fault.DOKIMOS
