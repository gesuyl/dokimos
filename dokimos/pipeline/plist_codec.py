"""JSON-safe encoding for captured preference plists.

The storage snapshot writes each preference plist as JSON, but plist values can
carry dates, binary data, ``UID`` and non-finite reals that JSON cannot
represent. :func:`encode_plist_values` tags those so the round-trip is lossless,
and :func:`plist_report_value` projects the encoded form back onto its plaintext
fields for scanning and preview.
"""

from __future__ import annotations

import math
import plistlib
from datetime import datetime
from typing import Any

PLIST_ENCODING = "tagged-v1"
_PLIST_TAG = "$plist"


def encode_plist_values(plist: dict[str, Any]) -> dict[str, Any]:
    """Keep preference keys as strings and tag values that JSON cannot represent."""
    return {key: _plist_value(value) for key, value in plist.items()}


def _plist_value(value: Any) -> Any:
    if isinstance(value, dict):
        encoded = encode_plist_values(value)
        if _PLIST_TAG in encoded:
            return {_PLIST_TAG: ["dict", encoded]}
        return encoded
    if isinstance(value, list):
        return [_plist_value(item) for item in value]
    if isinstance(value, datetime):
        return {_PLIST_TAG: ["date", value.isoformat()]}
    if isinstance(value, bytes):
        # Hex keeps the bytes reversible without generating text-token matches.
        return {_PLIST_TAG: ["data", value.hex()]}
    if isinstance(value, plistlib.UID):
        return {_PLIST_TAG: ["uid", value.data]}
    if isinstance(value, float) and not math.isfinite(value):
        return {_PLIST_TAG: ["real", repr(value)]}
    return value


def plist_report_value(value: Any) -> Any:
    """Project encoded values onto their plaintext fields for scanning and preview."""
    if isinstance(value, list):
        return [plist_report_value(item) for item in value]
    if not isinstance(value, dict):
        return value
    if _PLIST_TAG in value:
        tag = value[_PLIST_TAG]
        if not isinstance(tag, list) or len(tag) != 2:
            return "<typed plist value>"
        kind, payload = tag
        if kind == "data":
            return "<plist data>"
        if kind != "dict" or not isinstance(payload, dict):
            return "<typed plist value>"
        value = payload
    return {key: plist_report_value(item) for key, item in value.items()}
