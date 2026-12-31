"""github — GitHub's own serving platform (distinct from github-pages/Fastly)."""

from w4f.attribution import attribute
from w4f.scanner import fingerprint


def _probe(headers, ips=("45.33.0.1",), cname=()):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": list(ips),
         "cname": list(cname), "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers,
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


GITHUB_APP = {"server": "github.com", "x-github-request-id": "4522:AB",
              "x-github-edge-region": "southeastasia", "x-github-backend": "Kubernetes"}


def test_github_app_is_recognised():
    r = _probe(GITHUB_APP)
    assert "github" in [m["vendor"] for m in r["verdict"]]
    assert r["attribution"]["vendor"] == "github"
    assert r["attribution"]["role"] == "origin"


def test_gated_on_the_edge_region_header():
    # a host merely echoing Server: GitHub.com (no x-github-edge-region) must
    # NOT be called github
    assert "github" not in [m["vendor"] for m in _probe({"server": "github.com"})["verdict"]]
    # even with the request-id but no edge-region (a partial echo)
    assert "github" not in [m["vendor"] for m in
                            _probe({"server": "github.com",
                                    "x-github-request-id": "x"})["verdict"]]


def test_pages_host_stays_fastly_with_github_as_layer():
    # GitHub Pages (github infra fronted by Fastly) carries the same github
    # headers AND Fastly's x-served-by. github must be a LAYER under the Fastly
    # edge, never a rival that makes the host ambiguous.
    pages = dict(GITHUB_APP)
    pages["x-served-by"] = "cache-iad-kcgs7200139-IAD"
    pages["x-cache"] = "HIT"
    r = _probe(pages)
    assert r["attribution"]["vendor"] == "fastly"
    assert r["attribution"]["role"] == "edge"
    assert "github" in [l["vendor"] for l in r["attribution"].get("layers", [])]


def test_github_is_not_an_edge_rival():
    # with no real edge present, github (origin) is reported but as role origin,
    # not a confident edge attribution
    r = _probe(GITHUB_APP)
    assert r["attribution"]["role"] == "origin"
