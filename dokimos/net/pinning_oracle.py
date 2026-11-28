"""Classify TLS pinning from baseline and instrumented traffic windows."""

from __future__ import annotations


def _present(flows: list[dict]) -> bool:
    """True iff any row carries a non-empty decrypted `path`.

    A `status: null` row WITH a path counts (the upstream-fail signature —
    TLS was decrypted, no response came); a row without a path is the
    pin-refused shape and counts as absent.
    """
    return any(bool(flow.get("path")) for flow in flows)


def classify(control: list[dict], app_without: list[dict], app_with: list[dict]) -> str:
    """Classify pinning based on decrypted HTTPS in the observed traffic windows."""
    if not _present(control):
        return "broken-path"
    if _present(app_without):
        return "unpinned"
    if _present(app_with):
        return "pinned"
    return "indeterminate"
