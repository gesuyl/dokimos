import io
import re
import time

from dokimos.host.live import CREATE_STAGES, StageLog, stage_for

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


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


def _plain(lines: list[str]) -> list[str]:
    return [_ANSI.sub("", line) for line in lines]


def test_stage_for_maps_the_whole_pipeline():
    assert stage_for("$ vphone-cli vm template find --json --device iPhone17,3") == "find template"
    assert stage_for("$ vphone-cli vm new template-89d6e582 --cpu 8") == "create machine"
    assert stage_for("$ vphone-cli fw prepare t x") == "prepare firmware"
    assert stage_for("$ vphone-cli fw kernelcache t") == "prepare firmware"
    assert stage_for("$ vphone-cli fw patch t") == "patch firmware"
    assert stage_for("  dfu  CDHash: 8920babd") == "restore"
    assert stage_for("[CFW]AMFIIsCDHashInTrustCache: always allow") == "patch firmware"
    assert stage_for("[cfw] recorded variant jb, device iPhone99,11") == "install CFW"
    assert stage_for("$ vphone-cli vm template trim t --tier standard") == "trim template"
    assert stage_for("$ vphone-cli vm template setup t") == "setup template"
    assert stage_for("$ vphone-cli vm template adopt t") == "adopt template"
    assert stage_for("$ vphone-cli vm create Durian --template b3f8") == "clone machine"
    assert stage_for("$ vphone-cli vm launch Durian") == "first boot"
    assert stage_for("[+] 28 kernelcache patches applied") is None


def test_non_tty_passes_lines_through(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = io.StringIO()  # isatty() -> False
    live = StageLog(stream)
    assert not live.enabled
    live.feed("one")
    live.feed("two")
    live.finish("done")
    assert stream.getvalue() == "one\ntwo\ndone\n"


def test_stages_advance_never_go_backwards(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = StageLog(_Tty(), clock=lambda: 0.0)
    live.feed("$ vphone-cli vm template find --json")
    live.feed("$ vphone-cli fw patch t")
    live.feed("$ vphone-cli vm template find again")  # earlier stage -> ignored
    frame = _plain(live.frame())
    assert frame[0] == "  ✓ find template"
    assert frame[1] == "  ✓ create machine"  # skipped, so ticked off
    assert frame[2] == "  ✓ prepare firmware"
    assert "patch firmware" in frame[3] and "(0:00)" in frame[3]  # active + elapsed
    assert frame[4] == "  ○ restore"
    live.finish()


def test_log_window_is_a_fixed_size(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = StageLog(_Tty(), tail=6, clock=lambda: 0.0)
    assert len(live.frame()) == len(CREATE_STAGES) + 1 + 6  # stages + rule + tail
    live.feed("one")
    live.feed("two")
    assert len(live.frame()) == len(CREATE_STAGES) + 1 + 6
    live.finish()


def test_keep_alive_ticker_redraws_while_silent(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = _Tty()
    live = StageLog(stream, tick=0.01)
    live.feed("$ vphone-cli vm template find")
    before = len(stream.text())
    time.sleep(0.1)  # no further feed: the ticker must keep redrawing
    live.finish()
    assert len(stream.text()) > before


def test_no_color_disables_the_window(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    stream = _Tty()
    live = StageLog(stream)
    assert not live.enabled
    live.feed("x")
    assert stream.text() == "x\n"
