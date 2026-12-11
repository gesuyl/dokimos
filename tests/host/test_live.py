import io
import time

from dokimos.host.live import LiveLog, stage_for


class _Tty:
    def __init__(self) -> None:
        self.parts: list[str] = []

    def isatty(self) -> bool:
        return True

    def write(self, text: str) -> None:
        self.parts.append(text)

    def flush(self) -> None:
        pass

    def text(self) -> str:
        return "".join(self.parts)


def test_stage_for_labels_the_pipeline_commands():
    assert stage_for("$ vphone-cli vm template trim t4 --tier standard") == "trimming template"
    assert stage_for("$ vphone-cli vm template setup t4 --strict") == "setting up template"
    assert (
        stage_for("$ vphone-cli vm create Durian --template b3f8 --skip-first-boot")
        == "cloning template"
    )
    assert stage_for("$ vphone-cli vm create Durian --iphone-source x") == "creating machine"
    assert stage_for("$ vphone-cli vm launch Durian") == "booting machine"
    assert stage_for("[cfw] recorded variant jb") == "installing CFW"
    assert stage_for("ordinary progress line") is None


def test_non_tty_passes_lines_through(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = io.StringIO()  # isatty() -> False
    live = LiveLog(stream)
    assert not live.enabled
    live.feed("one")
    live.feed("two")
    live.finish("done")
    assert stream.getvalue() == "one\ntwo\ndone\n"


def test_window_keeps_the_last_lines_and_tracks_the_stage(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = LiveLog(_Tty(), tail=2, clock=lambda: 0.0)
    for i in range(5):
        live.feed(f"line {i}")
    live.feed("$ vphone-cli vm create Durian --template b3f8")
    frame = live.frame()
    assert frame[0].startswith("  ") and "cloning template" in frame[0]
    assert frame[1:] == ["line 4", "$ vphone-cli vm create Durian --template b3f8"]
    live.finish()


def test_keep_alive_ticker_redraws_while_the_child_is_silent(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = _Tty()
    live = LiveLog(stream, tail=1, tick=0.01)
    live.feed("a")  # one frame from the child
    before = len(stream.text())
    time.sleep(0.1)  # no further feed: the ticker must keep redrawing
    live.finish()
    assert len(stream.text()) > before


def test_tty_redraws_in_place_and_clears_on_finish(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = _Tty()
    live = LiveLog(stream, tail=1)
    live.feed("a")
    live.feed("b")
    live.finish("summary")
    out = stream.text()
    assert "\x1b[" in out  # cursor control, not a plain dump
    assert "\x1b[38;5;245m" in out  # dimmed log text
    assert "summary" in out


def test_no_color_disables_the_window(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    stream = _Tty()
    live = LiveLog(stream, tail=2)
    assert not live.enabled
    live.feed("x")
    assert stream.text() == "x\n"


def test_progress_repaint_collapses_to_the_last_segment(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = LiveLog(_Tty(), tail=3, clock=lambda: 0.0)
    live.feed("downloading 10%\rdownloading 90%")
    assert live.frame()[1] == "downloading 90%"
    live.finish()
