import pytest

from dokimos.host import preflight
from dokimos.host.preflight import _probe_sip
from dokimos.host.runner import CommandResult


class _Runner:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def run(self, args, timeout=None):
        return CommandResult(list(args), 0, self.stdout, "")


@pytest.fixture(autouse=True)
def _csrutil(monkeypatch):
    monkeypatch.setattr(preflight, "_resolve_csrutil", lambda: "/usr/bin/csrutil")


# Option A: `csrutil enable --without debug` → "unknown (Custom Configuration)".
_CUSTOM_DEBUG_DISABLED = """System Integrity Protection status: unknown (Custom Configuration).

Configuration:
\tApple Internal: disabled
\tKext Signing: enabled
\tFilesystem Protections: enabled
\tDebugging Restrictions: disabled
\tDTrace Restrictions: enabled
"""

# SIP fully enabled — note `Apple Internal: disabled` is present even here.
_FULLY_ENABLED = """System Integrity Protection status: enabled.

Configuration:
\tApple Internal: disabled
\tKext Signing: enabled
\tFilesystem Protections: enabled
\tDebugging Restrictions: enabled
\tDTrace Restrictions: enabled
"""

_FULLY_DISABLED = "System Integrity Protection status: disabled.\n"


def test_relaxed_debugging_passes_and_does_not_echo_unknown():
    out = _probe_sip(_Runner(_CUSTOM_DEBUG_DISABLED))
    assert out.status == "pass"
    assert "debugging restrictions disabled" in out.detail.lower()
    assert "unknown" not in out.detail.lower()


def test_fully_disabled_sip_passes():
    out = _probe_sip(_Runner(_FULLY_DISABLED))
    assert out.status == "pass" and "disabled" in out.detail.lower()


def test_fully_enabled_sip_fails_despite_apple_internal_disabled():
    # The old substring check passed this because "Apple Internal: disabled"
    # is always present; the floor is the debugging-restrictions line.
    out = _probe_sip(_Runner(_FULLY_ENABLED))
    assert out.status == "fail"
    assert "without debug" in (out.remediation or "")


def test_unparsed_output_is_unknown_not_a_lying_pass():
    out = _probe_sip(_Runner("csrutil: something unexpected\n"))
    assert out.status == "unknown"
