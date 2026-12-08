import io

from PIL import Image

from dokimos.env.vision import install_sheet_button_present


def png(size=(400, 800), boxes=(), base=(120, 120, 120)) -> bytes:
    img = Image.new("RGB", size, base)
    for x, y, w, h in boxes:
        for row in range(y, y + h):
            for col in range(x, x + w):
                img.putpixel((col, row), (40, 90, 230))  # blue: b>180, b>r+60, g>60
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_install_sheet_detection_matches_legacy_threshold():
    sheet = png(size=(1290, 2796), boxes=[(960, 2400, 300, 140)])  # lower-right region
    assert install_sheet_button_present(sheet) is True
    assert install_sheet_button_present(png(size=(1290, 2796))) is False
