import pytest

from dokimos.report.model import Finding


def test_finding_is_frozen():
    f = Finding("s1", "secrets", "t", ("MASVS-CRYPTO-1",), "high", "confirmed", (), "n", "p")
    with pytest.raises(Exception):  # noqa: B017 — frozen-dataclass mutation, brief-mandated blind assert
        f.title = "x"  # type: ignore[misc]
