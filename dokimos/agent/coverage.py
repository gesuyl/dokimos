"""Track playbook executions alongside automated MASTG coverage."""

from __future__ import annotations

AGENT_AUTOMATED: frozenset[str] = frozenset()


def agent_refs() -> dict[str, tuple[str, ...]]:
    """test_id -> ("agent",) for build_rows' refs map (matrix merge)."""
    return {test_id: ("agent",) for test_id in AGENT_AUTOMATED}
