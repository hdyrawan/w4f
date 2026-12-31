"""Thread-safety guard for the concurrent sweep.

w4f scans hosts across a ThreadPoolExecutor (cli.py), so `fingerprint()`,
`attribute()`, `assess()`, `match_block_page()` and `vendor_nets()` run from many
threads at once, touching process-global caches: `_NET_CACHE` (locked),
`_REQ_NET_CACHE` and `_BLOCK_RULE_CACHE` (idempotent lazy inits), the compiled
signature table. A race there would corrupt an attribution or crash a sweep — a
bug class the single-threaded unit/fuzz tests structurally cannot catch.

This hammers those paths from many threads starting with COLD caches (so the
lazy-init race windows are actually exercised) and asserts the concurrent results
are byte-identical to the single-threaded results. If a future change adds unsafe
shared mutable state, this fails.
"""

from __future__ import annotations

import concurrent.futures as cf

from w4f import vendors as _vendors
from w4f import scanner as _scanner
from w4f.attribution import attribute
from w4f.exposure import assess
from w4f.scanner import fingerprint, match_block_page


def _cases():
    # varied result trees that exercise netblock / header / cookie / cname / ptr
    # matching (and thus vendor_nets + _REQ_NET_CACHE) across different vendors
    out = []
    samples = [
        {"ips": ["104.18.0.10"], "cname": [], "ptr": [],
         "tls": {"http": {"status": "HTTP/2 200", "headers": {"cf-ray": "x"},
                          "set-cookie-list": []}}},
        {"ips": ["151.101.0.1"], "cname": [], "ptr": [],
         "tls": {"http": {"status": "HTTP/2 200", "headers": {"x-served-by": "cache"},
                          "set-cookie-list": []}}},
        {"ips": ["203.0.113.9"], "cname": ["x.edgekey.net"], "ptr": ["x.akamai.com"],
         "tls": {"http": {"status": "HTTP/2 403", "headers": {"server": "AkamaiGHost"},
                          "set-cookie-list": []}}},
        {"ips": ["203.0.113.5"], "cname": [], "ptr": [],
         "tls": {"http": {"status": "HTTP/1.1 200", "headers": {}, "set-cookie-list": []}}},
    ]
    for s in samples:
        s.setdefault("cert", {})
        out.append(s)
    return out


def _pipeline(r: dict):
    r = {**r}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    r["exposure"] = assess(r)
    # also hammer the block-rule cache path with an input that really matches a
    # rule, and return the matched vendor (a stable, discriminating value) so the
    # cross-thread equality below actually proves _BLOCK_RULE_CACHE is built
    # consistently under concurrency — not the near-always-true bool it was.
    mb = match_block_page("attention required! | cloudflare", "",
                          "cloudflare ray id", "HTTP/1.1 403")
    mb_vendor = mb.get("vendor") if isinstance(mb, dict) else None
    return ([(m["vendor"], m["confidence"]) for m in r["verdict"]],
            r["attribution"]["state"], r["exposure"]["exposure"], mb_vendor)


def test_concurrent_pipeline_matches_single_threaded():
    cases = _cases()
    # single-threaded baseline FIRST (populates caches), captured as truth
    expected = [_pipeline(r) for r in cases]
    # the block probe must really match, or the cross-thread check degrades to
    # comparing None==None and proves nothing about the block-rule cache
    assert all(e[3] == "cloudflare" for e in expected), \
        "block-page probe stopped matching — the concurrency guard is now vacuous"

    # now COLD the lazy caches to force the init races under concurrency
    _scanner._REQ_NET_CACHE.clear()
    _scanner._BLOCK_RULE_CACHE = None
    _vendors._NET_CACHE.clear()

    work = [cases[i % len(cases)] for i in range(400)]
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(_pipeline, work))

    # every concurrent result must equal the single-threaded truth for its case
    for i, got in enumerate(results):
        assert got == expected[i % len(cases)], \
            f"concurrency divergence at {i}: {got} != {expected[i % len(cases)]}"


def test_vendor_nets_cold_cache_concurrent():
    # vendor_nets is lock-protected; hammer it cold from many threads and assert
    # every thread sees the same compiled nets (no half-built list escapes).
    from w4f.vendors import VENDORS, vendor_nets
    names = [n for n, r in VENDORS.items() if r.get("nets")][:20]
    expected = {n: [str(x) for x in vendor_nets(n)] for n in names}
    _vendors._NET_CACHE.clear()

    def _one(n):
        return n, [str(x) for x in vendor_nets(n)]

    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        for n, nets in ex.map(_one, names * 20):
            assert nets == expected[n]
