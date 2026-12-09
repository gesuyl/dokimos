"""Error taxonomy for the vphone 2.x substrate.

Failures are classified into the three planes the architecture keeps apart
(`docs/foundations/target-architecture.md` §1): the **environment** (VM, host,
transport), the **target** (the app and its UI), and **Dokimos** itself.

vphoned's own error `code` (the vphone guest-control reference) maps onto a plane
here, so the run pipeline can surface an environment fault apart from a target
finding or our own bug.
"""

from __future__ import annotations

from typing import Literal

#: The three planes. `environment` is the VM / host / transport; `target` is the
#: app under assessment; `dokimos` is our own bug or misuse of the layer.
Plane = Literal["environment", "target", "dokimos"]

# vphoned error code -> plane. An unrecognised code is treated as a target fault
# (the guest refused an operation about itself).
_CODE_TO_PLANE: dict[str, Plane] = {
    "unavailable": "environment",
    "permission": "environment",
    "location_services_off": "environment",
    "not_found": "target",
    "invalid_operation": "target",
    "bootstrap_already_installed": "target",
    "invalid_param": "dokimos",
    "force_required": "dokimos",
}


def classify_code(code: str | None) -> Plane:
    """Map a vphoned ``code`` to a plane (default: ``target``)."""
    if code is None:
        return "target"
    return _CODE_TO_PLANE.get(code, "target")


class Vphone2Error(Exception):
    """Base for every failure raised by the vphone 2.x layer."""

    def __init__(
        self,
        message: str,
        *,
        diagnosis: str = "",
        plane: Plane = "environment",
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.diagnosis = diagnosis
        self.plane = plane
        self.code = code


class TransportError(Vphone2Error):
    """The host<->guest channel failed: socket down, CLI missing, app not running."""

    def __init__(self, message: str, *, diagnosis: str = "") -> None:
        super().__init__(message, diagnosis=diagnosis, plane="environment")


class GuestError(Vphone2Error):
    """vphoned refused a call. ``code`` and ``hint`` come from its error object."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        hint: str | None = None,
        diagnosis: str = "",
    ) -> None:
        super().__init__(
            message,
            diagnosis=diagnosis or (hint or ""),
            plane=classify_code(code),
            code=code,
        )
        self.hint = hint

    @classmethod
    def from_rpc(cls, code: str | None, message: str, hint: str | None = None) -> GuestError:
        return cls(f"vphoned refused: {message}", code=code, hint=hint)
