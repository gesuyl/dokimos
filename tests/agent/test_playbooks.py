import tomllib
from pathlib import Path

import pytest

import dokimos
from dokimos.agent.playbooks import Budget, PlaybookError, load_playbooks

GOOD = """
test_id = "MASTG-TEST-0301"
title = "t"
goal = "g"
preconditions = ["app launched"]
steps = ["vm_elements"]
evidence = ["screenshot"]
budget = { reads = 40, taps = 10, wall_secs = 120 }
"""


def _dir(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "playbooks"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def test_loads_sorted_with_default_budget(tmp_path):
    no_budget = GOOD.replace("budget = { reads = 40, taps = 10, wall_secs = 120 }\n", "")
    root = _dir(
        tmp_path,
        {
            "a.toml": GOOD,
            "b.toml": no_budget.replace("MASTG-TEST-0301", "MASTG-TEST-0299"),
        },
    )
    playbooks = load_playbooks(root)
    assert [p.test_id for p in playbooks] == ["MASTG-TEST-0301", "MASTG-TEST-0299"]
    assert playbooks[0].budget == Budget(reads=40, taps=10, wall_secs=120)
    assert playbooks[1].budget == Budget()  # no budget line → defaults


def test_unknown_test_id_is_loud(tmp_path):
    root = _dir(tmp_path, {"bad.toml": GOOD.replace("MASTG-TEST-0301", "MASTG-TEST-9999")})
    with pytest.raises(PlaybookError, match="bad.toml"):
        load_playbooks(root)


def test_duplicate_test_id_is_loud(tmp_path):
    root = _dir(tmp_path, {"a.toml": GOOD, "b.toml": GOOD})
    with pytest.raises(PlaybookError, match="duplicate"):
        load_playbooks(root)


def _mangled(old: str, new: str) -> str:
    assert old in GOOD
    return GOOD.replace(old, new)


def test_empty_steps_is_loud(tmp_path):
    root = _dir(tmp_path, {"x.toml": _mangled('steps = ["vm_elements"]', "steps = []")})
    with pytest.raises(PlaybookError, match="steps"):
        load_playbooks(root)


def test_empty_evidence_is_loud(tmp_path):
    root = _dir(tmp_path, {"x.toml": _mangled('evidence = ["screenshot"]', "evidence = []")})
    with pytest.raises(PlaybookError, match="evidence"):
        load_playbooks(root)


def test_nonpositive_budget_is_loud(tmp_path):
    root = _dir(tmp_path, {"x.toml": _mangled("reads = 40", "reads = 0")})
    with pytest.raises(PlaybookError, match="positive"):
        load_playbooks(root)


def test_unknown_budget_key_is_loud(tmp_path):
    root = _dir(tmp_path, {"x.toml": _mangled("reads = 40", "raeds = 40")})
    with pytest.raises(PlaybookError, match="unknown budget keys"):
        load_playbooks(root)


def test_repo_playbooks_are_exactly_the_manual_tests():
    """The playbook set IS the coverage overlay's `needs-runtime-manual` set —
    no gaps, no orphans. (The other tests are needs-source / out-of-scope, or
    partial and covered by a check, so they need no playbook.)"""
    repo_root = Path(dokimos.__file__).resolve().parents[1]
    overlay = tomllib.loads((repo_root / "dokimos" / "mastg" / "coverage.toml").read_text())
    manual = {
        tid for tid, entry in overlay["status"].items() if entry["status"] == "needs-runtime-manual"
    }
    playbooks = load_playbooks()  # the repo root
    assert {p.test_id for p in playbooks} == manual
