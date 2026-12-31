"""Passive HTTP/2 SETTINGS observation: the pure parser and the guarded capture.

A server sends a SETTINGS frame unprompted after the h2 handshake (RFC 7540 3.5),
so recording it is read-only. These tests exercise the parser against crafted
prefaces and the capture against a mock socket, so no live h2 server is needed.
The capture MUST be non-disruptive: any failure leaves http2 absent, never raises.
"""
from __future__ import annotations

import pytest

from w4f.scanner import parse_http2_settings, _capture_h2_settings


def _frame(ftype, flags, stream, payload):
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + (stream & 0x7fffffff).to_bytes(4, "big") + payload)


def _setting(sid, val):
    return sid.to_bytes(2, "big") + val.to_bytes(4, "big")


def _preface():
    # a realistic server preface: SETTINGS (5 params) then WINDOW_UPDATE
    payload = (_setting(1, 65536) + _setting(3, 100) + _setting(4, 1048576)
               + _setting(5, 16384) + _setting(6, 65536))
    return _frame(0x4, 0, 0, payload) + _frame(0x8, 0, 0, (983041).to_bytes(4, "big"))


class TestParser:
    def test_realistic_preface(self):
        r = parse_http2_settings(_preface())
        assert r["settings"] == {"HEADER_TABLE_SIZE": 65536, "MAX_CONCURRENT_STREAMS": 100,
                                 "INITIAL_WINDOW_SIZE": 1048576, "MAX_FRAME_SIZE": 16384,
                                 "MAX_HEADER_LIST_SIZE": 65536}
        # the fingerprint is the Akamai-style <settings>|<window_update>|<frames>
        assert r["fingerprint"] == "1:65536,3:100,4:1048576,5:16384,6:65536|983041|4-8"
        assert r["window_update"] == 983041
        assert r["frame_order"] == ["SETTINGS", "WINDOW_UPDATE"]

    def test_settings_order_preserved_in_fingerprint(self):
        # the server's SETTINGS order is itself a discriminator — keep it, don't sort
        r = parse_http2_settings(_frame(0x4, 0, 0, _setting(3, 128) + _setting(1, 4096)))
        assert r["fingerprint"].split("|")[0] == "3:128,1:4096"

    def test_no_window_update(self):
        # SETTINGS only (no WINDOW_UPDATE): window_update absent, fingerprint has empty middle
        r = parse_http2_settings(_frame(0x4, 0, 0, _setting(3, 100)))
        assert "window_update" not in r
        assert r["fingerprint"] == "3:100||4"
        assert r["frame_order"] == ["SETTINGS"]

    def test_frame_order_captures_priority_frames(self):
        # Akamai-distinctive: PRIORITY frames in the preface are part of the signal
        pre = (_frame(0x4, 0, 0, _setting(3, 100)) + _frame(0x2, 0, 1, b"\x00\x00\x00\x00\x10")
               + _frame(0x8, 0, 0, (100).to_bytes(4, "big")))
        r = parse_http2_settings(pre)
        assert r["frame_order"] == ["SETTINGS", "PRIORITY", "WINDOW_UPDATE"]
        assert r["fingerprint"].endswith("|100|4-2-8")

    def test_frame_chain_is_bounded(self):
        # a hostile long frame chain must not produce an unbounded frame_order list
        pre = _frame(0x4, 0, 0, _setting(3, 1)) + _frame(0x2, 0, 1, b"") * 5000
        r = parse_http2_settings(pre)
        assert len(r["frame_order"]) <= 32

    def test_unknown_setting_id_kept_by_number(self):
        # a vendor-specific/experimental setting stays observed under its number
        r = parse_http2_settings(_frame(0x4, 0, 0, _setting(99, 7)))
        assert r["settings"] == {"99": 7}
        assert r["fingerprint"].split("|")[0] == "99:7"

    def test_empty_and_short(self):
        assert parse_http2_settings(b"") is None
        assert parse_http2_settings(b"\x00\x00") is None

    def test_settings_ack_is_not_a_fingerprint(self):
        # an ACK carries no parameters (length 0) — not an observation
        assert parse_http2_settings(_frame(0x4, 0x1, 0, b"")) is None

    def test_garbage_and_truncated(self):
        assert parse_http2_settings(b"\xde\xad\xbe\xef\x00\x00\x00\x00\x00") is None
        assert parse_http2_settings(_frame(0x4, 0, 0, _setting(1, 65536))[:10]) is None

    def test_settings_not_first_frame(self):
        # a WINDOW_UPDATE ahead of SETTINGS must still be found
        pre = _frame(0x8, 0, 0, (1).to_bytes(4, "big")) + _frame(0x4, 0, 0, _setting(3, 128))
        assert parse_http2_settings(pre)["settings"] == {"MAX_CONCURRENT_STREAMS": 128}


class _MockTS:
    def __init__(self, data=b"", raise_on_recv=None):
        self._data = data
        self._raise = raise_on_recv
        self.timeout = None

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        if self._raise:
            raise self._raise
        return self._data[:n]


class TestCapture:
    def test_capture_records_settings(self):
        out = {}
        _capture_h2_settings(_MockTS(_preface()), out)
        assert out["http2"]["settings"]["MAX_CONCURRENT_STREAMS"] == 100

    def test_capture_absent_when_no_settings(self):
        out = {}
        _capture_h2_settings(_MockTS(b""), out)
        assert "http2" not in out

    def test_capture_never_raises_on_recv_error(self):
        # a server that waits for the client preface (recv times out) or any
        # socket error must leave http2 absent and NOT raise
        out = {}
        _capture_h2_settings(_MockTS(raise_on_recv=OSError("timed out")), out)
        assert "http2" not in out
