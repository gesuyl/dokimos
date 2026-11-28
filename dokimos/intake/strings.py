"""Shared printable-string extraction: ASCII and UTF-16LE runs with offsets."""

from __future__ import annotations

import re

_ASCII = re.compile(rb"[\x20-\x7e]{8,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")


def extract_strings(data: bytes, min_len: int = 8) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for match in _ASCII.finditer(data):
        if match.end() - match.start() >= min_len:
            out.append((match.start(), match.group().decode()))
    for match in _UTF16.finditer(data):
        if (match.end() - match.start()) // 2 >= min_len:
            out.append((match.start(), match.group().decode("utf-16-le")))
    return out
