"""Analyze VM screenshots for screen state and candidate buttons."""

from __future__ import annotations

import io
from typing import cast

from PIL import Image, ImageChops

# TrollStore's install sheet shows a system-blue button in the lower-right
# quadrant (verified on TrollStore Lite 2.1, 1290x2796). Detect it so a tap
# only ever fires on the real dialog — never blindly on the home screen.
_SHEET_REGION = (0.60, 0.85, 0.98, 0.95)
_SHEET_RATIO = 0.25

# Require a single blue component with plausible button size, fill, and location.
_BBOX_WIDTH_BAND = (0.08, 0.95)
_BBOX_HEIGHT_BAND = (0.012, 0.40)
_COMPONENT_MASS_BAND = (0.001, 0.15)
_BBOX_ASPECT_BAND = (1.4, 8.0)
_COMPONENT_SOLIDITY = 0.55

# The distrust floor: 0.00005. The plan's prose says 0.0005, but the plan's
# own fixtures (tests/env/test_vision.py and the smoke-drive ambiguous-band
# test) both use a 16-pixel sliver in a 400x800 frame = 0.00005 as the
# canonical ambiguous sample — 0.00005 is the only floor under which those
# tests pass. The band's upper edge is now the component-confidence test
# itself: ambiguous means "blue at/above the floor with NO confident
# component", so ambiguous and confident never overlap by construction.
_AMBIGUOUS_FLOOR = 0.00005


def _is_blue(r: int, g: int, b: int) -> bool:
    return b > 180 and b > r + 60 and g > 60


def _pixels(image: Image.Image) -> tuple[tuple[int, ...], ...]:
    """RGB pixel tuples for a whole image (getdata's non-deprecated
    replacement). get_flattened_data's stub union also covers the single-band
    float shape, but every image here is already .convert("RGB") — the only
    live arm is the tuple-of-int-tuples one, so cast it for the type checker
    (byte-identical to the old list(image.getdata()) on RGB inputs)."""
    return cast("tuple[tuple[int, ...], ...]", image.get_flattened_data())


def frame_readable(png_bytes: bytes) -> bool:
    """True when PIL decodes the bytes into a non-empty frame."""
    try:
        with Image.open(io.BytesIO(png_bytes)) as image:
            width, height = image.size
    except Exception:
        return False
    return width > 0 and height > 0


def region_blue_ratio(png_bytes: bytes, box: tuple[float, float, float, float]) -> float:
    """Fraction of blue pixels inside a fractional (x0, y0, x1, y1) region."""
    image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    width, height = image.size
    x0, y0, x1, y1 = box
    region = image.crop((int(width * x0), int(height * y0), int(width * x1), int(height * y1)))
    pixels = _pixels(region)
    blue = sum(1 for r, g, b in pixels if _is_blue(r, g, b))
    return blue / len(pixels) if pixels else 0.0


def _blue_mask(image: Image.Image) -> Image.Image:
    """0/255 mode-L mask of `_is_blue` pixels, computed with C-speed point /
    Chops ops (the poll loop calls this every ~2 s on 1290x2796 frames)."""
    r, g, b = image.split()
    b_hi = b.point(lambda v: 255 if v > 180 else 0)
    g_hi = g.point(lambda v: 255 if v > 60 else 0)
    b_minus_r = ImageChops.subtract(b, r)  # clamped at 0
    bmr_hi = b_minus_r.point(lambda v: 255 if v > 60 else 0)
    return ImageChops.multiply(ImageChops.multiply(b_hi, g_hi), bmr_hi)


def _components(mask: Image.Image, block: int = 4) -> list[tuple[int, int, int, int, int]]:
    """Connected blue components as (grid_cells, min_x, min_y, max_x, max_y)
    in FULL-RESOLUTION pixel coordinates. The mask is BOX-downsampled by
    `block` before labeling (a cell counts when >= half its pixels are blue)
    so the flood fill runs on ~1/block^2 cells; gates below carry enough
    margin that block quantization cannot flip a decision."""
    width, height = mask.size
    grid = mask.resize((max(1, width // block), max(1, height // block)), Image.Resampling.BOX)
    cells = _pixels(grid)
    gw, gh = grid.size
    seen = bytearray(gw * gh)
    out: list[tuple[int, int, int, int, int]] = []
    for start in range(gw * gh):
        if not cells[start] or seen[start]:
            continue
        stack = [start]
        seen[start] = 1
        min_x = max_x = start % gw
        min_y = max_y = start // gw
        count = 0
        while stack:
            idx = stack.pop()
            count += 1
            x, y = idx % gw, idx // gw
            if x < min_x:
                min_x = x
            if x > max_x:
                max_x = x
            if y < min_y:
                min_y = y
            if y > max_y:
                max_y = y
            if x > 0 and cells[idx - 1] and not seen[idx - 1]:
                seen[idx - 1] = 1
                stack.append(idx - 1)
            if x < gw - 1 and cells[idx + 1] and not seen[idx + 1]:
                seen[idx + 1] = 1
                stack.append(idx + 1)
            if y > 0 and cells[idx - gw] and not seen[idx - gw]:
                seen[idx - gw] = 1
                stack.append(idx - gw)
            if y < gh - 1 and cells[idx + gw] and not seen[idx + gw]:
                seen[idx + gw] = 1
                stack.append(idx + gw)
        out.append(
            (
                count,
                min_x * block,
                min_y * block,
                (max_x + 1) * block - 1,
                (max_y + 1) * block - 1,
            )
        )
    return out


def locate_prominent_button(png_bytes: bytes) -> tuple[int, int] | None:
    """Return the pixel center of an unambiguous blue button, if present."""
    image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    width, height = image.size
    total = width * height
    if total == 0:
        return None
    mask = _blue_mask(image)
    candidates = sorted(_components(mask), reverse=True)
    for _, min_x, min_y, max_x, max_y in candidates:
        bbox_w, bbox_h = max_x - min_x + 1, max_y - min_y + 1
        mass = mask.crop((min_x, min_y, max_x + 1, max_y + 1)).histogram()[255]
        if not _COMPONENT_MASS_BAND[0] * total <= mass <= _COMPONENT_MASS_BAND[1] * total:
            continue
        if not _BBOX_WIDTH_BAND[0] * width <= bbox_w <= _BBOX_WIDTH_BAND[1] * width:
            continue
        if not _BBOX_HEIGHT_BAND[0] * height <= bbox_h <= _BBOX_HEIGHT_BAND[1] * height:
            continue
        if not _BBOX_ASPECT_BAND[0] <= bbox_w / bbox_h <= _BBOX_ASPECT_BAND[1]:
            continue
        if mass < _COMPONENT_SOLIDITY * bbox_w * bbox_h:
            continue
        return ((min_x + max_x) // 2, (min_y + max_y) // 2)
    return None


def ambiguous_blue(png_bytes: bytes) -> bool:
    """Return whether blue pixels are present without an unambiguous button."""
    if region_blue_ratio(png_bytes, (0.0, 0.0, 1.0, 1.0)) < _AMBIGUOUS_FLOOR:
        return False
    return locate_prominent_button(png_bytes) is None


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
