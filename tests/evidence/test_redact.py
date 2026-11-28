from dokimos.evidence.redact import fingerprint, redact, redact_cross_family


def test_fingerprint_stable_and_short():
    assert fingerprint("abc") == fingerprint("abc")
    assert len(fingerprint("abc")) == 12 and fingerprint("abc") != fingerprint("abd")


def test_redact_masks_named_secrets_with_fingerprint():
    out = redact("key=DOKIMOS_FX_API_2f8d1c64b09a end", ["DOKIMOS_FX_API_2f8d1c64b09a"])
    assert "DOKIMOS_FX_API" not in out
    assert "<redacted:" in out and fingerprint("DOKIMOS_FX_API_2f8d1c64b09a") in out


def test_redact_masks_generic_long_hex_and_bearer():
    out = redact("h=deadbeefdeadbeefdeadbeefdeadbeef auth=Bearer abc.def.ghi1234567890")
    assert "deadbeefdeadbeefdeadbeefdeadbeef" not in out
    assert "Bearer abc" not in out or "<redacted" in out


def test_cross_family_survives_planted_http_url():
    line = 'url: URL(string: "http://api.dokimos.test/dev-config")!'
    assert "http://api.dokimos.test/dev-config" in redact_cross_family(line)


def test_cross_family_redacts_keyword_adjacent_literal():
    line = 'let api_key = "Zr43caNQ9v1xLp0wT2sB"'
    out = redact_cross_family(line)
    assert "Zr43caNQ9v1xLp0wT2sB" not in out and "<redacted:" in out


def test_cross_family_redacts_bearer_anywhere():
    out = redact_cross_family('header = "Bearer abcdef12345678"')
    assert "abcdef12345678" not in out


def test_cross_family_leaves_keyword_free_lines_alone():
    line = 'label = "settings.bundle.title"'
    assert "settings.bundle.title" in redact_cross_family(line)
