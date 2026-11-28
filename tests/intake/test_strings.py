from dokimos.intake.strings import extract_strings


def test_ascii_and_utf16_with_absolute_offsets():
    # 'abcde' would be 5 chars < min 8, so plant an 8+ ascii run plus a utf16 run
    data = b"\x00abcdefgh\xff\x00" + "utf16string".encode("utf-16-le")
    out = extract_strings(data, min_len=8)
    texts = [t for _, t in out]
    assert "abcdefgh" in texts
    assert any(t.startswith("utf16string") for t in texts)
    ascii_off = next(o for o, t in out if t == "abcdefgh")
    assert data[ascii_off : ascii_off + 8] == b"abcdefgh"


def test_short_runs_are_dropped():
    assert extract_strings(b"\x00short\xff", min_len=8) == []
