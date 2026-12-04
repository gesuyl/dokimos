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


_LITERAL_START = re.compile(r'(#+)?("""|")')


@dataclass(frozen=True)
class _StringLiteral:
    end: str
    escape: str


def blank_swift_comments(text: str) -> str:
    """Blank comments while preserving line positions and string literals."""
    out: list[str] = []
    i, n = 0, len(text)
    depth = 0
    # Interpolations use the code lexer again until their parentheses close.
    frames: list[_StringLiteral | int] = []
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        frame = frames[-1] if frames else None
        if isinstance(frame, _StringLiteral):
            if text.startswith(frame.escape, i):
                end = i + len(frame.escape) + 1
                out.append(text[i:end])
                if text[end - 1 : end] == "(":
                    frames.append(1)
                i = end
            elif text.startswith(frame.end, i):
                out.append(frame.end)
                i += len(frame.end)
                frames.pop()
            else:
                out.append(ch)
                i += 1
            continue
        if depth == 0 and (ch == '"' or (ch == "#" and (i == 0 or text[i - 1] != "#"))):
            opener = _LITERAL_START.match(text, i)
            if opener is not None:
                hashes = opener[1] or ""
                frames.append(_StringLiteral(opener[2] + hashes, "\\" + hashes))
                out.append(opener[0])
                i = opener.end()
                continue
        if depth == 0 and ch == "/" and nxt == "/":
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
            if isinstance(frame, int):
                if ch == "(":
                    frames[-1] = frame + 1
                elif ch == ")":
                    if frame == 1:
                        frames.pop()
                    else:
                        frames[-1] = frame - 1
            out.append(ch)
            i += 1
    return "".join(out)


def _compile(patterns: tuple[str, ...]) -> list[re.Pattern[str]]:
    return [re.compile(p) for p in patterns]


def scan(
    root: Path,
    files: Sequence[Path],
    rules: Sequence[Rule],
    *,
    unreadable: list[Path] | None = None,
) -> list[Hit]:
    compiled = [
        (rule, _compile(rule.any_of), _compile(rule.all_of), _compile(rule.unless_any))
        for rule in rules
    ]
    hits: list[Hit] = []
    for path in files:
        try:
            original = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if unreadable is not None:
                unreadable.append(path)
            continue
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
