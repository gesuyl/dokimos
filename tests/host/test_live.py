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


def test_stage_for_maps_the_new_stage_markers():
    assert stage_for("# stage find template") == "find template"
    assert stage_for("# stage patch firmware") == "patch firmware"
    assert stage_for("# stage install CFW") == "install CFW"
    assert stage_for("# stage first boot") == "first boot"
    assert stage_for("# stage not a real stage") is None


def test_stage_for_keeps_the_cfw_output_markers():
    assert stage_for("[CFW]AMFIIsCDHashInTrustCache: always allow") == "patch firmware"
    assert stage_for("[cfw] recorded variant jb, device iPhone99,11") == "install CFW"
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
    live.feed("# stage find template")
    live.feed("# stage patch firmware")
    live.feed("# stage find template")  # earlier stage -> ignored
    frame = _plain(live.frame())
    assert frame[0] == "  ✓ find template  [0:00]"  # done, with its duration
    assert frame[1] == "  ✓ create machine"  # skipped, so ticked off (no duration)
    assert frame[2] == "  ✓ prepare firmware"
    assert "patch firmware" in frame[3] and "(0:00)" in frame[3]  # active + elapsed
    assert frame[4] == "  ○ restore"
    live.finish()


def test_done_stages_show_their_duration(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    now = {"t": 0.0}
    live = StageLog(_Tty(), clock=lambda: now["t"])
    live.feed("# stage prepare firmware")
    now["t"] = 90.0
    live.feed("# stage patch firmware")  # closes prepare at 1:30
    frame = _plain(live.frame())
    assert frame[2].strip() == "✓ prepare firmware  [1:30]"
    live.finish()


def test_the_marker_never_reaches_the_tail(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = StageLog(_Tty(), clock=lambda: 0.0)
    live.feed("# stage find template")
    live.feed("real output")
    tail = _plain(live.frame())[len(CREATE_STAGES) + 1 :]
    assert any("real output" in line for line in tail)
    assert not any("# stage" in line for line in tail)
    live.finish()


def test_sudo_lines_are_highlighted(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = StageLog(_Tty(), clock=lambda: 0.0)
    live.feed("ordinary output")
    live.feed("sudo: a password is required")
    tail = live.frame()[len(CREATE_STAGES) + 1 :]
    assert any("▶" in line and "sudo" in line for line in tail)
    assert not any("▶" in line and "ordinary" in line for line in tail)
    live.finish()


def test_finish_hides_the_tail(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    live = StageLog(_Tty(), clock=lambda: 0.0)
    live.feed("noise")
    assert len(live.frame()) == len(CREATE_STAGES) + 1 + 6
    live.finish()
    assert len(live.frame()) == len(CREATE_STAGES)  # the tail is gone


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
    live.feed("# stage find template")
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
