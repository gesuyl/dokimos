from dokimos.host.style import Styler, status_for, use_colour


def test_plain_status_cells_are_fixed_width():
    styler = Styler(colour=False)
    assert styler.status_cell("pass") == "OK  "
    assert styler.status_cell("fail") == "FAIL"
    assert styler.status_cell("warn") == "WARN"


def test_colour_status_cell_wraps_the_glyph_in_ansi():
    assert Styler(colour=True).status_cell("pass") == "\033[32m✓\033[0m"
    assert Styler(colour=True).status_cell("fail") == "\033[31m✗\033[0m"


def test_rows_align_the_detail_column():
    styler = Styler(colour=False)
    short = styler.row("pass", "arch", "arm64", width=14)
    long = styler.row("pass", "local network", "exempt", width=14)
    assert short.index("arm64") == long.index("exempt")


def test_not_ready_and_fix_lines_are_indented():
    styler = Styler(colour=False)
    assert styler.fix("do the thing") == "      fix: do the thing"


def test_status_for_maps_the_verdict_vocabulary():
    assert status_for("ok") == "pass"
    assert status_for("degraded") == "warn"
    assert status_for("blocked") == "fail"


class _Stream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_use_colour_needs_a_tty_that_has_not_opted_out(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)
    assert use_colour(_Stream(tty=True))
    assert not use_colour(_Stream(tty=False))

    monkeypatch.setenv("NO_COLOR", "1")
    assert not use_colour(_Stream(tty=True))

    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "dumb")
    assert not use_colour(_Stream(tty=True))
