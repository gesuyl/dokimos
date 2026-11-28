"""Native SAST engine: combinator matching over comment-blanked source.

Semantics reimplemented from the standard "regex rule table" approach
(per-file AND / AND-NOT combinators, comment blanking, file:line capture)
— GPL-clean: no code or patterns copied from any reference implementation.
A hit is a LEAD for manual review; the checks layer decides severity/status.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from dokimos.report.model import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    masvs_refs: tuple[str, ...]
    mastg_refs: tuple[str, ...]
    any_of: tuple[str, ...] = ()
    all_of: tuple[str, ...] = ()
    unless_any: tuple[str, ...] = ()
    languages: tuple[str, ...] = ("swift",)  # schema for later ObjC tables; engine ignores in v1

    def __post_init__(self) -> None:
        if not self.any_of and not self.all_of:
            raise ValueError(f"rule {self.id!r} must define any_of or all_of")


@dataclass(frozen=True)
class Hit:
    rule_id: str
    path: str  # POSIX, relative to the scan root
    line: int
    matched_text: str  # the original (unblanked) line, stripped


def blank_swift_comments(text: str) -> str:
    """Replace // and (nested) /* */ comments with spaces; keep newlines so
    offsets map 1:1 to the original. A // preceded by ':' is NOT a comment
    (URL scheme separator — http:// literals must survive). String literals
    are otherwise NOT tracked (accepted limitation; rules know)."""
    out: list[str] = []
    i, n = 0, len(text)
    depth = 0  # block-comment nesting (Swift block comments nest)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        prev = text[i - 1] if i > 0 else ""
        if depth == 0 and ch == "/" and nxt == "/" and prev != ":":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif depth == 0 and ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
        elif depth > 0 and ch == "/" and nxt == "*":
            depth += 1
            out.append("  ")
            i += 2
        elif depth > 0 and ch == "*" and nxt == "/":
            depth -= 1
            out.append("  ")
            i += 2
        elif depth > 0:
            out.append("\n" if ch == "\n" else " ")
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _compile(patterns: tuple[str, ...]) -> list[re.Pattern[str]]:
    return [re.compile(p) for p in patterns]


def scan(root: Path, files: Sequence[Path], rules: Sequence[Rule]) -> list[Hit]:
    compiled = [
        (rule, _compile(rule.any_of), _compile(rule.all_of), _compile(rule.unless_any))
        for rule in rules
    ]
    hits: list[Hit] = []
    for path in files:
        try:
            original = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue  # counted by the caller's inventory; engine is pure
        source_lines = original.splitlines()
        blanked = blank_swift_comments(original)
        blanked_lines = blanked.splitlines()
        rel = path.relative_to(root).as_posix()
        for rule, any_p, all_p, unless_p in compiled:
            if unless_p and any(p.search(blanked) for p in unless_p):
                continue
            any_side = bool(any_p) and any(p.search(blanked) for p in any_p)
            all_side = bool(all_p) and all(p.search(blanked) for p in all_p)
            if not (any_side or all_side):
                continue
            # file is flagged: emit one Hit per line any relevant pattern hits
            relevant = any_p + all_p
            for line_no, line in enumerate(blanked_lines, start=1):
                if any(p.search(line) for p in relevant):
                    original_line = (
                        source_lines[line_no - 1].strip() if line_no <= len(source_lines) else ""
                    )
                    hits.append(Hit(rule.id, rel, line_no, original_line))
    return hits
