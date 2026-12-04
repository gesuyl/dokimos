# tests/sast/test_engine.py
import tempfile
from pathlib import Path

import pytest

from dokimos.sast.engine import Hit, Rule, blank_swift_comments, scan


def _rule(**kw) -> Rule:
    defaults = dict(id="r", title="t", severity="info", masvs_refs=(), mastg_refs=())
    defaults.update(kw)
    return Rule(**defaults)


def test_blank_line_and_block_comments_preserving_newlines():
    src = "let a = 1 // trailing\n/* multi\nline */ let b = 2\nlet c = 3"
    out = blank_swift_comments(src)
    assert "\n" in out and out.count("\n") == src.count("\n")
    assert "trailing" not in out and "multi" not in out and "line" not in out or "*/" not in out
    assert "let a = 1" in out and "let b = 2" in out and "let c = 3" in out


def test_block_comments_nest_swift_style():
    src = "/* outer /* inner */ still comment */ let a = 1"
    out = blank_swift_comments(src)
    assert "outer" not in out and "still comment" not in out and "let a = 1" in out


def test_comments_inside_literals_are_preserved():
    out = blank_swift_comments('let s = "a//b"')
    assert "a//b" in out
    out = blank_swift_comments('let u = "http://api.test/x"')
    assert "http://api.test/x" in out
    out = blank_swift_comments("// comment http://api.test/x")
    assert "api.test" not in out  # a REAL comment still blanks entirely


@pytest.mark.parametrize("literal", ['"/*"', '#"/* "#', '"""\n/*\n"""', r'"escaped \" /*"'])
def test_literal_comment_marker_does_not_hide_later_code(literal):
    source = f"let example = {literal}\nlet visible = 1 // actual comment"
    cleaned = blank_swift_comments(source)

    assert len(cleaned) == len(source)
    assert cleaned.count("\n") == source.count("\n")
    assert "let visible = 1" in cleaned
    assert "actual comment" not in cleaned


def test_nested_literal_in_interpolation_does_not_hide_later_code():
    source = r'let example = "result \("/*")"' + "\nlet visible = 1 // actual comment"
    cleaned = blank_swift_comments(source)

    assert len(cleaned) == len(source)
    assert "let visible = 1" in cleaned
    assert "actual comment" not in cleaned


def test_rule_requires_any_of_or_all_of():
    with pytest.raises(ValueError, match="any_of|all_of"):
        _rule()
    _rule(any_of=("x",))  # fine
    _rule(all_of=("x",))  # fine


def _scan(files: dict[str, str], rules: list[Rule]) -> list[Hit]:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "src"
        root.mkdir()
        for name, text in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        return scan(root, [root / n for n in files], rules)


def test_any_of_flags_each_matching_line_with_original_text():
    rule = _rule(id="dep", any_of=(r"\bUIWebView\b",))
    hits = _scan({"A.swift": "let v = UIWebView()\nlet b = 2\nUIWebView(frame: .zero)"}, [rule])
    assert [(h.rule_id, h.path, h.line) for h in hits] == [
        ("dep", "A.swift", 1),
        ("dep", "A.swift", 3),
    ]
    assert hits[0].matched_text == "let v = UIWebView()"


def test_all_of_is_per_file_not_per_line():
    rule = _rule(id="pair", all_of=(r"serverTrust", r"URLCredential\(trust:"))
    both = "let t = challenge.serverTrust\nlet c = URLCredential(trust: t)"
    one = "let t = challenge.serverTrust"
    hits = _scan({"Both.swift": both, "One.swift": one}, [rule])
    assert [(h.path, h.line) for h in hits] == [("Both.swift", 1), ("Both.swift", 2)]


def test_unless_any_suppresses_file_with_validation_present():
    rule = _rule(
        id="bypass",
        all_of=(r"serverTrust", r"URLCredential\(trust:"),
        unless_any=(r"SecTrustEvaluate",),
    )
    raw = "let t = serverTrust\nlet c = URLCredential(trust: t)\nSecTrustEvaluateWithError(t)"
    none = "let t = serverTrust\nlet c = URLCredential(trust: t)"
    hits = _scan({"Guarded.swift": raw, "Raw.swift": none}, [rule])
    assert [h.path for h in hits] == ["Raw.swift", "Raw.swift"]


def test_rule_with_both_any_of_and_all_of_flags_on_either_side():
    rule = _rule(
        id="either",
        any_of=(r"\bUIWebView\b",),
        all_of=(r"serverTrust", r"URLCredential\(trust:"),
    )
    only_any = "let v = UIWebView()"
    only_all = "let t = serverTrust\nlet c = URLCredential(trust: t)"
    hits = _scan(
        {"AnySide.swift": only_any, "AllSide.swift": only_all, "Neither.swift": "let b = 2"}, [rule]
    )
    assert sorted((h.path, h.line) for h in hits) == [
        ("AllSide.swift", 1),
        ("AllSide.swift", 2),
        ("AnySide.swift", 1),
    ]


def test_comments_do_not_trigger_rules():
    rule = _rule(id="dep", any_of=(r"\bUIWebView\b",))
    hits = _scan({"A.swift": "// UIWebView mention\n/* UIWebView */ let b = 2"}, [rule])
    assert hits == []


def test_relative_paths_are_posix():
    rule = _rule(id="dep", any_of=(r"\bUIWebView\b",))
    hits = _scan({"Sub/Dir/A.swift": "UIWebView()"}, [rule])
    assert hits[0].path == "Sub/Dir/A.swift"
