"""Detect the TrollStore install button in a VM screenshot.

The drive no longer makes any screen-state or element decision from pixels —
those come from the frida element bridge and the notifyutil state probe. The
one remaining pixel read is TrollStore's install sheet, whose system-blue
button has no runtime handle to query: the dialog fallback taps it by
color, and the root helper is the primary install route.
"""

from __future__ import annotations

import io
from typing import cast

from PIL import Image

# TrollStore's install sheet shows a system-blue button in the lower-right
# quadrant (verified on TrollStore Lite 2.1, 1290x2796). Detect it so a tap
# only ever fires on the real dialog — never blindly on the home screen.
_SHEET_REGION = (0.60, 0.85, 0.98, 0.95)
_SHEET_RATIO = 0.25


def _is_blue(r: int, g: int, b: int) -> bool:
    return b > 180 and b > r + 60 and g > 60


def _pixels(image: Image.Image) -> tuple[tuple[int, ...], ...]:
    """RGB pixel tuples for a whole image (getdata's non-deprecated
    replacement). get_flattened_data's stub union also covers the single-band
    float shape, but every image here is already .convert("RGB") — the only
    live arm is the tuple-of-int-tuples one, so cast it for the type checker
    (byte-identical to the old list(image.getdata()) on RGB inputs)."""
    return cast("tuple[tuple[int, ...], ...]", image.get_flattened_data())


def install_sheet_button_present(png_bytes: bytes) -> bool:
    """TrollStore-sheet Install-button detection (byte-compatible with the
    legacy intake `_install_button_present`): > 25% blue in the lower-right
    region."""
    image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    width, height = image.size
    x0, y0, x1, y1 = _SHEET_REGION
    region = image.crop((int(width * x0), int(height * y0), int(width * x1), int(height * y1)))
    pixels = _pixels(region)
    blue = sum(1 for r, g, b in pixels if _is_blue(r, g, b))
    return blue > len(pixels) * _SHEET_RATIO
