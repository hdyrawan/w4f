"""Seeded mutation-fuzz of the wire parsers that handle attacker-controlled bytes.

w4f's contract is "never raise on a probe": a hostile or malformed response must
degrade into the result dict, never crash the scan. The hand-written cases in
test_review_hardening / test_qa_gaps cover known shapes; this adds a deterministic
mutation fuzzer (stdlib `random`, fixed seed — reproducible, no new dependency)
that throws thousands of random and structured-mutation inputs at the four
byte/text parsers and asserts each neither raises nor violates its output shape.

A 60k-iteration run found zero failures; this bounded, seeded version (fast
enough for CI) guards against a future parser edit introducing a crash path.
"""

from __future__ import annotations

import random

import pytest

from w4f.scanner import (
    _valid_ips,
    parse_http2_settings,
    parse_http_response,
    sanitize_text,
)

_FRAGS = [
    b"HTTP/1.1 200 OK", b"HTTP/2 403", b"\r\n", b"\n", b"\r", b":",
    b"set-cookie: x=1", b"server:", b"  :  ", b"a" * 300, b"\x00", b"\xff\xfe",
    b"<title>", b"</title>", b"content-type: text/html", b"\r\n\r\n", b"\n\n",
    b"x" * 5000, b"::::", b"transfer-encoding: chunked", b"\x80\x81\x82",
    b"<title>" * 50, b"</title>" * 50, b":" * 100, b"\n" * 100, b"\t", b"%s", b"{}",
]
# control/bidi/zero-width chars sanitize_text must always remove
_MUST_STRIP = "\x00\x01\x07\x1b\u202e\u200b\ufeff"


def _rand_bytes(rng, maxlen=2000):
    return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, maxlen)))


def _structured(rng):
    out = b""
    for _ in range(rng.randint(0, 40)):
        f = rng.choice(_FRAGS)
        if rng.random() < 0.3:
            f = bytes(b ^ (rng.getrandbits(8) if rng.random() < 0.1 else 0) for b in f)
        out += f
    return out


def _h2_frames(rng):
    out = b""
    for _ in range(rng.randint(0, 20)):
        length = rng.randint(0, 20)
        ftype = rng.randint(0, 12)
        stream = rng.getrandbits(32)
        body = bytes(rng.getrandbits(8)
                     for _ in range(rng.choice([length, length + 1, 0, 6])))
        out += (length.to_bytes(3, "big") + bytes([ftype, rng.getrandbits(8)])
                + stream.to_bytes(4, "big") + body)
    if rng.random() < 0.3:
        out += bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 9)))
    return out


def test_parse_http_response_never_raises():
    rng = random.Random(0xA11CE)
    for _ in range(2500):
        data = rng.choice([_rand_bytes(rng), _structured(rng), b""])
        r = parse_http_response(data)      # must not raise
        assert isinstance(r, dict)
        assert {"status", "headers", "set-cookie-list", "title"} <= set(r)
        assert isinstance(r["headers"], dict)
        assert isinstance(r["set-cookie-list"], list)
        assert isinstance(r["status"], str) and isinstance(r["title"], str)
        # parsed header names/values and the title are sanitized
        for bad in _MUST_STRIP:
            assert bad not in r["title"]
            assert all(bad not in k and bad not in v for k, v in r["headers"].items())


def test_parse_http2_settings_never_raises():
    rng = random.Random(0xB0B)
    for _ in range(2500):
        data = rng.choice([_rand_bytes(rng, 300), _h2_frames(rng), b""])
        r = parse_http2_settings(data)     # must not raise
        assert r is None or isinstance(r, dict)
        if isinstance(r, dict):
            assert isinstance(r.get("fingerprint", ""), str)
            assert isinstance(r.get("settings", {}), dict)


def test_sanitize_text_always_strips_dangerous_chars():
    rng = random.Random(0xDECAF)
    for _ in range(2500):
        src = rng.choice([_rand_bytes(rng, 100), _structured(rng), b"\x00\x01"])
        s = sanitize_text(src.decode("latin-1", "replace"))   # must not raise
        assert isinstance(s, str)
        for bad in _MUST_STRIP:
            assert bad not in s


def test_valid_ips_never_raises():
    rng = random.Random(0xF00D)
    pool = ["1.2.3.4", "::1", "999.999.1.1", "", "10.0.0.1", "notanip",
            "2001:db8::1", "0.0.0.0", "255.255.255.255", ":", "x" * 50]
    for _ in range(2500):
        vals = [rng.choice(pool) for _ in range(rng.randint(0, 6))]
        out = _valid_ips(vals, rng.choice([4, 6]))            # must not raise
        assert isinstance(out, list) and all(isinstance(x, str) for x in out)
