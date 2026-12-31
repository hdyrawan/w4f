"""Seeded fuzz of the attribution engine against hostile-value result trees.

Companion to test_parser_fuzz (which fuzzes the byte parsers). The threat model
here is precise: resolve()/tls_probe() always build a WELL-STRUCTURED result dict,
but every string inside it (header values, CNAMEs, PTRs, cert issuer/SAN, title,
cookies, the h2 fingerprint) is controlled by the remote host. This fuzzer keeps
the structure valid and fills it with hostile values — long strings, control/bidi
chars, vendor-marker lookalikes, CJK/emoji runs, IP literals — then runs the full
fingerprint -> attribute -> assess pipeline, asserting no function raises and the
state/exposure output shapes hold.

A 40k-iteration exploratory run found zero failures; this bounded, seeded version
runs fast enough for CI and guards against a future engine edit that crashes on a
hostile observation ("never raise on a probe", extended to the attribution layer).
"""

from __future__ import annotations

import random

from w4f.attribution import attribute
from w4f.exposure import assess
from w4f.scanner import fingerprint

_HOSTILE = [
    "", "a" * 5000, "cloudflare", "x" + "\u202e" * 10, "incap_ses_1_2=abc",
    "104.18.0.10", "::1", "\x00\x01", "../../etc", "%s%s%n", "cf-ray",
    "ddospro.kubewaf.com", "x.edgekey.net", "AmazonS3", "<script>", "server",
    "\u4e00\u4e8c\u4e09" * 100, "TS01abcdef=1", "\U0001f525" * 50, "1:4096,3:100|5|4-8",
]


def _hv(rng):
    return rng.choice(_HOSTILE)


def _hlist(rng, maxn=5):
    return [_hv(rng) for _ in range(rng.randint(0, maxn))]


def _build_result(rng):
    ips = rng.choice([["104.18.0.10"], ["203.0.113.9", "2001:db8::1"], [], _hlist(rng, 3)])
    headers = {
        rng.choice(["server", "x-cache", "cf-ray", "via", "set-cookie",
                    "x-amz-cf-id", "content-type", "h"]): _hv(rng)
        for _ in range(rng.randint(0, 8))
    }
    return {
        "host": "h", "hostport": "h:443", "port": 443,
        "ips": ips, "cname": _hlist(rng, 4), "ptr": _hlist(rng, 4),
        "ptr_by_ip": {rng.choice(["104.18.0.10", "203.0.113.9", "x"]): _hlist(rng, 2)
                      for _ in range(rng.randint(0, 3))},
        "cert": rng.choice([{}, {"issuer": _hv(rng), "issuer_org": _hv(rng),
                                 "san": _hlist(rng, 3), "subject": _hv(rng),
                                 "spki_sha256": _hv(rng)}]),
        "tls": {
            "http": {"status": rng.choice(["HTTP/1.1 200 OK", "HTTP/2 403", "", _hv(rng)]),
                     "headers": headers, "set-cookie-list": _hlist(rng, 4),
                     "title": _hv(rng), "head_text": _hv(rng).lower(),
                     "body_text": _hv(rng).lower()},
            "http2": rng.choice([None, {"fingerprint": _hv(rng), "settings": {},
                                        "frame_order": []}]),
            "alpn": rng.choice([None, "h2", "http/1.1"]),
        },
        "https": rng.choice([None, {}, {"ech_public_name": _hv(rng),
                                        "alpn": _hlist(rng, 2), "ipv4hint": _hlist(rng, 2)}]),
        "redirects": _hlist(rng, 3), "final_host": _hv(rng),
        "interception": rng.choice([None, {"by": _hv(rng), "evidence": _hv(rng)}]),
        "mtls": rng.choice([None, True, False]),
        "error": rng.choice([None, "DNS did not resolve", _hv(rng)]),
        "error_class": rng.choice([None, "dns-nxdomain", _hv(rng)]),
    }


def test_pipeline_never_raises_on_hostile_values():
    rng = random.Random(0x5EED)
    for _ in range(1500):
        r = _build_result(rng)
        r["verdict"] = fingerprint(r)                 # must not raise
        assert isinstance(r["verdict"], list)
        r["attribution"] = attribute(r)               # must not raise
        assert isinstance(r["attribution"], dict) and "state" in r["attribution"]
        r["exposure"] = assess(r)                      # must not raise
        assert isinstance(r["exposure"], dict) and "exposure" in r["exposure"]
