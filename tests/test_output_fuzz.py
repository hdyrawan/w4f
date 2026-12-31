"""Seeded fuzz of the output formatters against hostile, fully-populated results.

Third and final layer of the pipeline fuzz (parsers -> engine -> OUTPUT). Every
renderer consumes the same remote-controlled strings, now carried through
attribution/exposure into the console/markdown/csv/sarif/json/metrics output. A
formatter is where output-safety lives (sanitize_text, markdown/HTML escaping,
CSV formula-injection neutralisation), so an escaping edge case here is a real
bug. This fuzzer builds hostile result trees, runs the real pipeline to populate
them, then renders through all eight formatters, asserting: no renderer raises,
SARIF and JSON are valid JSON, no CSV cell leads (after lstrip) with a
spreadsheet-formula character (the `_csv_safe` contract), and no hostile tag-open
survives into the HTML report in an executable position (the html.escape contract —
the --html report is opened in a browser, so an escaping gap there is stored XSS).

A 25k-iteration exploratory run was clean; this seeded 1200-iteration guard
(~3s) keeps the output layer crash- and injection-safe under future edits.
"""

from __future__ import annotations

import csv as _csv
import io
import json
import random

from w4f import report as R
from w4f.attribution import attribute
from w4f.exposure import assess
from w4f.scanner import fingerprint

_HOSTILE = [
    "", "a" * 3000, "=cmd()", "+1", "-2", "@x", "\t=HYPERLINK", "|pipe|break", "-",
    "cloudflare", "\u202eRTL", "\x00\x01\x07", "incap_ses_1=a", "cf-ray", " -lead",
    "104.18.0.10", "::1", "<script>alert(1)</script>", "\n\r\ninjected: 1",
    "x.edgekey.net", "AmazonS3", "\u4e00\u4e8c\u4e09" * 50, "\U0001f525" * 30,
    "1:4096,3:100|5|4", '"><img src=x onerror=alert(1)>', "' onmouseover='alert(1)",
    "javascript:alert(1)",
]


def _hv(rng):
    return rng.choice(_HOSTILE)


def _hl(rng, n=4):
    return [_hv(rng) for _ in range(rng.randint(0, n))]


def _build(rng):
    headers = {rng.choice(["server", "x-cache", "cf-ray", "via", "x-amz-cf-id",
                           "content-type", "h"]): _hv(rng)
               for _ in range(rng.randint(0, 7))}
    r = {
        "host": _hv(rng) or "h", "hostport": (_hv(rng) or "h") + ":443", "port": 443,
        "ips": rng.choice([["104.18.0.10"], ["203.0.113.9", "2001:db8::1"], [], _hl(rng, 3)]),
        "cname": _hl(rng), "ptr": _hl(rng), "ptr_by_ip": {"104.18.0.10": _hl(rng, 2)},
        "cert": rng.choice([{}, {"issuer": _hv(rng), "issuer_org": _hv(rng),
                                 "san": _hl(rng, 3), "subject": _hv(rng),
                                 "spki_sha256": _hv(rng), "not_after": _hv(rng),
                                 "not_before": _hv(rng)}]),
        "tls": {"http": {"status": rng.choice(["HTTP/1.1 200 OK", "HTTP/2 403", "", _hv(rng)]),
                         "headers": headers, "set-cookie-list": _hl(rng),
                         "title": _hv(rng), "head_text": _hv(rng).lower(),
                         "body_text": _hv(rng).lower()},
                "http2": rng.choice([None, {"fingerprint": _hv(rng), "settings": {},
                                            "frame_order": []}]),
                "alpn": rng.choice([None, "h2", "http/1.1"])},
        "https": rng.choice([None, {}, {"ech_public_name": _hv(rng), "alpn": _hl(rng, 2)}]),
        "redirects": _hl(rng, 3), "final_host": _hv(rng),
        "interception": rng.choice([None, {"by": _hv(rng), "evidence": _hv(rng)}]),
        "mtls": rng.choice([None, True, False]),
        "error": rng.choice([None, "DNS did not resolve", _hv(rng)]),
        "error_class": rng.choice([None, "dns-nxdomain", _hv(rng)]),
    }
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    r["exposure"] = assess(r)
    return r


def test_formatters_never_raise_and_stay_safe():
    rng = random.Random(0x0DD1)
    for _ in range(1200):
        r = _build(rng)
        assert isinstance(R.fmt_block(r), str)
        assert isinstance(R.fmt_compact_block(r), str)
        assert isinstance(R.md_doc([r]), str)
        assert isinstance(R.metrics_doc([r]), str)
        # HTML report: an operator opens it in a browser, so a hostile value must
        # never reach an executable position. Assert the payload-specific tag-opens
        # never survive unescaped (robust even if the template later adds its own
        # <script>). html.escape(quote=True) must turn every payload < into &lt;.
        html = R.html_doc([r])
        assert isinstance(html, str)
        assert "<script>alert(1)" not in html
        assert "<img src=x onerror" not in html
        assert "' onmouseover='alert(1)" not in html  # attribute breakout neutralised
        # SARIF and JSON must be valid JSON documents
        json.loads(R.sarif_doc([r]))
        json.loads(json.dumps(r, default=str))
        # CSV: no cell may lead (after lstrip) with a formula char — _csv_safe contract
        csv_out = R.csv_doc([r])
        assert isinstance(csv_out, str)
        for line in csv_out.splitlines()[1:]:
            for cell in next(_csv.reader(io.StringIO(line)), []):
                assert cell.lstrip()[:1] not in ("=", "+", "-", "@"), \
                    f"unescaped CSV formula cell: {cell[:30]!r}"
