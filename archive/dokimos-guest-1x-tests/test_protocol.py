import struct

import pytest

from dokimos.guest import protocol as pr
from dokimos.guest.events import GuestEvent
from dokimos.guest.faults import Fault


def test_frame_round_trip():
    decoder = pr.FrameDecoder()
    message = pr.request(7, "snapshot")
    assert list(decoder.feed(pr.encode_frame(message))) == [message]


def test_partial_feed_yields_nothing_then_one():
    decoder = pr.FrameDecoder()
    frame = pr.response_ok(1, {"a": 1})
    data = pr.encode_frame(frame)
    assert list(decoder.feed(data[:3])) == []
    assert decoder.pending() == 3
    assert list(decoder.feed(data[3:])) == [frame]


def test_two_frames_in_one_feed():
    decoder = pr.FrameDecoder()
    a = pr.response_ok(1, 1)
    b = pr.response_ok(2, 2)
    assert list(decoder.feed(pr.encode_frame(a) + pr.encode_frame(b))) == [a, b]


def test_event_message_round_trip():
    event = GuestEvent(seq=3, kind="tree_changed", t_guest=10.0, t_host=11.0, data={"labels": 4})
    assert pr.parse_event(pr.event_message(event)) == event


def test_response_error_round_trip():
    message = pr.response_error(9, Fault.ENVIRONMENT, "vm down")
    fault, text = pr.parse_error(message)
    assert fault is Fault.ENVIRONMENT
    assert text == "vm down"


def test_malformed_json_frame_raises():
    decoder = pr.FrameDecoder()
    bad = struct.pack(">I", len(b"not json")) + b"not json"
    with pytest.raises(pr.ProtocolError):
        list(decoder.feed(bad))


def test_oversized_declared_frame_raises():
    decoder = pr.FrameDecoder()
    with pytest.raises(pr.ProtocolError):
        list(decoder.feed(struct.pack(">I", pr.MAX_FRAME + 1)))


def test_parse_event_rejects_non_event():
    with pytest.raises(pr.ProtocolError):
        pr.parse_event({"type": "response", "id": 1})
