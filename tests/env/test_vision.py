import io

from PIL import Image

from dokimos.env.vision import (
    ambiguous_blue,
    frame_readable,
    install_sheet_button_present,
    locate_prominent_button,
)


def png(size=(400, 800), boxes=(), base=(120, 120, 120)) -> bytes:
    img = Image.new("RGB", size, base)
    for x, y, w, h in boxes:
        for row in range(y, y + h):
            for col in range(x, x + w):
                img.putpixel((col, row), (40, 90, 230))  # blue: b>180, b>r+60, g>60
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


BLUE_BUTTON = png(boxes=[(100, 360, 200, 80)])


def test_locate_prominent_button_confident():
    hit = locate_prominent_button(BLUE_BUTTON)
    assert hit is not None
    x, y = hit
    assert 180 <= x <= 320 and 380 <= y <= 440  # near button center (200±, 400±)


def test_blank_frame_is_none_but_not_ambiguous():
    assert locate_prominent_button(png()) is None
    assert ambiguous_blue(png()) is False


def test_tiny_blue_sliver_is_ambiguous():
    sliver = png(boxes=[(0, 0, 4, 4)])  # 16/320000 pixels ≈ 0.005% — band
    assert ambiguous_blue(sliver) is True


def test_frame_readable():
    assert frame_readable(BLUE_BUTTON) is True
    assert frame_readable(b"not a png") is False


def test_install_sheet_detection_matches_legacy_threshold():
    sheet = png(size=(1290, 2796), boxes=[(960, 2400, 300, 140)])  # lower-right region
    assert install_sheet_button_present(sheet) is True
    assert install_sheet_button_present(png(size=(1290, 2796))) is False


def png_fast(size=(1290, 2796), boxes=(), base=(120, 120, 120)) -> bytes:
    """Same as png() but via ImageDraw — the measured-scale boxes are too
    large for per-pixel loops in tests."""
    from PIL import ImageDraw

    img = Image.new("RGB", size, base)
    draw = ImageDraw.Draw(img)
    for x, y, w, h in boxes:
        draw.rectangle((x, y, x + w - 1, y + h - 1), fill=(40, 90, 230))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def ragged_wide_blob(x, y, w, h) -> list[tuple[int, int, int, int]]:
    """A connected but sparse blue region filling ~28% of its bbox (the
    measured ragged survivor: 813x514 bbox, 2.9% mass, 25% fill): dense
    horizontal stripes tied by a vertical spine."""
    boxes = [(x, y + row, w, 40) for row in range(0, h - 40, 80)]
    boxes.append((x + w // 2 - 10, y, 20, h))  # spine keeps it connected
    return boxes


PANEL = (1290, 2796)  # the golden VM's measured frame


def test_measured_wallpaper_ocean_is_not_confident():
    # measured drive-frame-1.png comp1: 23.072% mass, 1290x1735 full-width
    frame = png_fast(PANEL, boxes=[(0, 1061, 1290, 1735)])
    assert locate_prominent_button(frame) is None  # mass ceiling 15%


def test_measured_large_square_component_is_not_confident():
    # measured comp: 19.696% mass, 888x1410 (wfrac .688, hfrac .504)
    frame = png_fast(PANEL, boxes=[(402, 137, 888, 1410)])
    assert locate_prominent_button(frame) is None


def test_measured_ragged_wide_component_is_not_confident():
    # measured post-unlock comp4: 813x514 bbox, 2.901% mass, only 25% solid
    frame = png_fast(PANEL, boxes=ragged_wide_blob(100, 1900, 813, 514))
    assert locate_prominent_button(frame) is None  # solidity < 0.55


def test_measured_tall_and_square_blobs_are_not_confident():
    # measured: 131x210 (aspect .62) and 204x204 (aspect 1.0)
    frame = png_fast(PANEL, boxes=[(100, 400, 131, 210), (700, 1400, 204, 204)])
    assert locate_prominent_button(frame) is None  # aspect band [1.4, 8.0]


def test_capsule_at_measured_scale_is_confident():
    # a solid SwiftUI-capsule-scale button: 300x120 on the panel frame
    # (0.998% mass, wfrac .233, hfrac .043, aspect 2.5)
    frame = png_fast(PANEL, boxes=[(495, 1300, 300, 120)])
    hit = locate_prominent_button(frame)
    assert hit is not None
    x, y = hit
    assert 600 <= x <= 690 and 1320 <= y <= 1420  # capsule center ~ (645, 1360)


def test_smaller_capsule_with_margin_is_confident_and_not_ambiguous():
    # 200x80 capsule = 0.44% mass — below the OLD 0.5% whole-frame bar and
    # inside the OLD ambiguous band; confident now, ambiguous never
    frame = png_fast(PANEL, boxes=[(545, 1320, 200, 80)])
    assert locate_prominent_button(frame) is not None
    assert ambiguous_blue(frame) is False


def test_wallpaper_frame_is_ambiguous_not_ignored():
    frame = png_fast(PANEL, boxes=[(402, 137, 888, 1410)])
    assert ambiguous_blue(frame) is True
    assert locate_prominent_button(frame) is None
