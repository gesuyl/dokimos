"""The predicate DSL: a small, data-only language for step post-conditions (spec §14).

Grammar::

    pred     := event | snapshot | all_of | any_of | within
    event    := "event" "(" (arg ("," arg)*)? ")"
    arg      := IDENT "=" literal          # only `kind='…'`
              | PATH OP literal            # e.g. data.labels > 0
    snapshot := "snapshot" "(" PATH ")" OP literal
    all_of   := "all_of" "(" pred ("," pred)* ")"
    any_of   := "any_of" "(" pred ("," pred)* ")"
    within   := "within" "(" NUMBER "," pred ")"
    OP       := "==" | "!=" | "<" | "<=" | ">" | ">=" | "~"   # '~' = contains
    literal  := STRING | NUMBER | "true" | "false" | "null"
    PATH     := IDENT ("." IDENT)*

A predicate is evaluated against a :class:`Snapshot` and the events in the
current window (:func:`evaluate`). Plans carry the DSL text; code builds the
same AST by construction.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from dokimos.guest.events import GuestEvent
from dokimos.guest.state import Snapshot

_COMPARISONS = frozenset({"==", "!=", "<", "<=", ">", ">=", "~"})


class PredicateError(ValueError):
    """The DSL text is malformed."""


class _Missing:
    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return "<missing>"


_MISSING = _Missing()


@dataclass(frozen=True)
class _Eval:
    snapshot: Snapshot
    events: Sequence[GuestEvent]
    since: float | None
    until: float | None


class Predicate:
    """Base class for the predicate AST. Evaluate against a snapshot + event window."""

    def evaluate(
        self,
        snapshot: Snapshot,
        events: Sequence[GuestEvent] = (),
        *,
        since: float | None = None,
        until: float | None = None,
    ) -> bool:
        return self._eval(_Eval(snapshot, events, since, until))

    def to_dsl(self) -> str:
        """Render back to DSL text (``parse(s.to_dsl()) == s`` for parseable forms)."""
        return unparse(self)

    def _eval(self, ctx: _Eval) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError


@dataclass(frozen=True)
class Always(Predicate):
    """A predicate that always holds (e.g. an exploratory step with no expectation)."""

    def _eval(self, ctx: _Eval) -> bool:
        return True


@dataclass(frozen=True)
class EventMatch(Predicate):
    """Some event in the window matches ``kind`` and every constraint."""

    kind: str | None = None
    constraints: tuple[tuple[str, str, Any], ...] = ()

    def _eval(self, ctx: _Eval) -> bool:
        for event in ctx.events:
            if ctx.since is not None and event.t_host < ctx.since:
                continue
            if ctx.until is not None and event.t_host > ctx.until:
                continue
            if self.kind is not None and event.kind != self.kind:
                continue
            if all(
                _compare(op, _resolve(event, path), value) for path, op, value in self.constraints
            ):
                return True
        return False


@dataclass(frozen=True)
class SnapshotCmp(Predicate):
    """A snapshot field compares true against ``value``."""

    path: str
    op: str
    value: Any

    def _eval(self, ctx: _Eval) -> bool:
        return _compare(self.op, _resolve(ctx.snapshot, self.path), self.value)


@dataclass(frozen=True)
class AllOf(Predicate):
    parts: tuple[Predicate, ...]

    def _eval(self, ctx: _Eval) -> bool:
        return all(part._eval(ctx) for part in self.parts)


@dataclass(frozen=True)
class AnyOf(Predicate):
    parts: tuple[Predicate, ...]

    def _eval(self, ctx: _Eval) -> bool:
        return any(part._eval(ctx) for part in self.parts)


@dataclass(frozen=True)
class Within(Predicate):
    """``inner`` holds using events within ``secs`` of the window start."""

    secs: float
    inner: Predicate

    def _eval(self, ctx: _Eval) -> bool:
        base = ctx.since
        if base is None:
            base = min((e.t_host for e in ctx.events), default=0.0)
        bound = base + self.secs
        until = bound if ctx.until is None else min(bound, ctx.until)
        return self.inner._eval(replace(ctx, until=until))


def unparse(pred: Predicate) -> str:
    """Render a predicate back to DSL text.

    ``Always`` has no DSL form (a plan expresses "no expectation" by omitting
    ``expect``), so rendering it raises :class:`PredicateError`.
    """
    if isinstance(pred, Always):
        raise PredicateError("Always has no DSL form; omit `expect` instead")
    if isinstance(pred, EventMatch):
        args = [f"kind={_quote(pred.kind)}"] if pred.kind is not None else []
        args += [f"{path} {op} {_literal(value)}" for path, op, value in pred.constraints]
        return f"event({', '.join(args)})"
    if isinstance(pred, SnapshotCmp):
        return f"snapshot({pred.path}) {pred.op} {_literal(pred.value)}"
    if isinstance(pred, AllOf):
        return f"all_of({', '.join(unparse(part) for part in pred.parts)})"
    if isinstance(pred, AnyOf):
        return f"any_of({', '.join(unparse(part) for part in pred.parts)})"
    if isinstance(pred, Within):
        return f"within({_number(pred.secs)}, {unparse(pred.inner)})"
    raise PredicateError(f"cannot render {type(pred).__name__}")  # pragma: no cover - closed set


def _quote(text: str) -> str:
    body = text.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{body}'"


def _number(value: float) -> str:
    return repr(float(value)) if not float(value).is_integer() else f"{int(value)}.0"


def _literal(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _number(value)
    raise PredicateError(f"cannot render literal {value!r}")  # pragma: no cover - closed set


def _resolve(obj: Any, path: str) -> Any:
    """Resolve a dotted path over dataclass attributes and mapping keys."""
    current = obj
    for part in path.split("."):
        if isinstance(current, Mapping):
            current = current.get(part, _MISSING)
        else:
            current = getattr(current, part, _MISSING)
        if current is _MISSING:
            return _MISSING
    return current


def _compare(op: str, left: Any, right: Any) -> bool:
    if left is _MISSING:
        return False
    if op == "==":
        return bool(left == right)
    if op == "!=":
        return bool(left != right)
    if op == "~":
        return isinstance(left, str) and isinstance(right, str) and right in left
    if left is None or right is None:
        return False
    try:
        if op == "<":
            return bool(left < right)
        if op == "<=":
            return bool(left <= right)
        if op == ">":
            return bool(left > right)
        if op == ">=":
            return bool(left >= right)
    except TypeError:
        return False
    return False


# --- tokenizer / parser -----------------------------------------------------

_TOKEN = re.compile(
    r"""
      (?P<string>'(?:[^'\\]|\\.)*')
    | (?P<string2>"(?:[^"\\]|\\.)*")
    | (?P<number>\d+(?:\.\d+)?)
    | (?P<op>==|!=|<=|>=|~|<|>|=)
    | (?P<path>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
    | (?P<punct>[(),])
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class _Token:
    kind: str  # string | number | op | path | punct
    value: str
    pos: int


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    cursor = 0
    for match in _TOKEN.finditer(text):
        if text[cursor : match.start()].strip():
            raise PredicateError(f"unexpected input at {cursor}: {text[cursor : match.start()]!r}")
        group = match.lastgroup
        assert group is not None
        kind = "string" if group in ("string", "string2") else group
        tokens.append(_Token(kind=kind, value=match.group(), pos=match.start()))
        cursor = match.end()
    if text[cursor:].strip():
        raise PredicateError(f"unexpected trailing input: {text[cursor:]!r}")
    return tokens


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self._tokens = tokens
        self._i = 0

    def _peek(self) -> _Token | None:
        return self._tokens[self._i] if self._i < len(self._tokens) else None

    def _advance(self) -> _Token:
        token = self._peek()
        if token is None:
            raise PredicateError("unexpected end of input")
        self._i += 1
        return token

    def _expect_punct(self, char: str) -> None:
        token = self._advance()
        if token.kind != "punct" or token.value != char:
            raise PredicateError(f"expected {char!r}, got {token.value!r}")

    def _accept_punct(self, char: str) -> bool:
        token = self._peek()
        if token is not None and token.kind == "punct" and token.value == char:
            self._i += 1
            return True
        return False

    def parse(self) -> Predicate:
        predicate = self._parse_predicate()
        if self._peek() is not None:
            raise PredicateError(f"trailing tokens after predicate: {self._peek()}")
        return predicate

    def _parse_predicate(self) -> Predicate:
        token = self._peek()
        if token is None or token.kind != "path":
            raise PredicateError(
                f"expected a predicate, got {None if token is None else token.value!r}"
            )
        name = token.value
        if name == "event":
            return self._parse_event()
        if name == "snapshot":
            return self._parse_snapshot()
        if name in ("all_of", "any_of"):
            return self._parse_logic(name)
        if name == "within":
            return self._parse_within()
        raise PredicateError(f"unknown predicate {name!r}")

    def _parse_event(self) -> Predicate:
        self._advance()  # 'event'
        self._expect_punct("(")
        kind: str | None = None
        constraints: list[tuple[str, str, Any]] = []
        if not self._accept_punct(")"):
            while True:
                path_token = self._advance()
                if path_token.kind != "path":
                    raise PredicateError(f"expected a path in event(), got {path_token.value!r}")
                following = self._advance()
                if following.kind == "op" and following.value == "=":
                    literal = self._parse_literal()
                    if path_token.value != "kind":
                        raise PredicateError("only `kind` may be a keyword argument")
                    kind = str(literal)
                elif following.kind == "op" and following.value in _COMPARISONS:
                    constraints.append((path_token.value, following.value, self._parse_literal()))
                else:
                    raise PredicateError(f"expected '=' or a comparison, got {following.value!r}")
                if self._accept_punct(","):
                    continue
                self._expect_punct(")")
                break
        return EventMatch(kind, tuple(constraints))

    def _parse_snapshot(self) -> Predicate:
        self._advance()  # 'snapshot'
        self._expect_punct("(")
        path_token = self._advance()
        if path_token.kind != "path":
            raise PredicateError(f"expected a path in snapshot(), got {path_token.value!r}")
        self._expect_punct(")")
        op_token = self._advance()
        if op_token.kind != "op" or op_token.value not in _COMPARISONS:
            raise PredicateError(f"expected a comparison, got {op_token.value!r}")
        return SnapshotCmp(path_token.value, op_token.value, self._parse_literal())

    def _parse_logic(self, name: str) -> Predicate:
        self._advance()
        self._expect_punct("(")
        parts = [self._parse_predicate()]
        while self._accept_punct(","):
            parts.append(self._parse_predicate())
        self._expect_punct(")")
        return AllOf(tuple(parts)) if name == "all_of" else AnyOf(tuple(parts))

    def _parse_within(self) -> Predicate:
        self._advance()  # 'within'
        self._expect_punct("(")
        number = self._advance()
        if number.kind != "number":
            raise PredicateError(f"expected a number for within(), got {number.value!r}")
        self._expect_punct(",")
        inner = self._parse_predicate()
        self._expect_punct(")")
        return Within(float(number.value), inner)

    def _parse_literal(self) -> Any:
        token = self._advance()
        if token.kind == "string":
            return _unquote(token.value)
        if token.kind == "number":
            return float(token.value) if "." in token.value else int(token.value)
        if token.kind == "path" and token.value in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[token.value]
        raise PredicateError(f"expected a literal, got {token.value!r}")


def _unquote(text: str) -> str:
    inner = text[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            out.append({"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"'}.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse(text: str) -> Predicate:
    """Parse DSL ``text`` into a :class:`Predicate`, raising :class:`PredicateError`."""
    if not text or not text.strip():
        raise PredicateError("empty predicate")
    return _Parser(_tokenize(text)).parse()
