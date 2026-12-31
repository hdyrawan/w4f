"""WAF/CDN/bot signatures added in 0.5.0 from vendor documentation.

Passive signals are tested through fingerprint(); block-page (--verify) signals
through match_block_page(). Hosts/markers here are generic, not scan results.
"""

import pytest

from w4f.scanner import fingerprint, match_block_page, parse_http_response


def _names(headers=None, cookies=None, cname=None):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": ["192.0.2.10"],
         "cname": cname or [], "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False, "http": {
             "status": "HTTP/1.1 200 OK", "headers": headers or {},
             "set-cookie-list": cookies or []}}}
    return [m["vendor"] for m in fingerprint(r)]


def _block(body, status="HTTP/1.1 403 Forbidden"):
    raw = f"{status}\r\nContent-Type: text/html\r\n\r\n".encode() + body.encode()
    p = parse_http_response(raw)
    return match_block_page(p["title"], p["head_text"], p["body_text"], p["status"])


# --- passive positives ------------------------------------------------------

@pytest.mark.parametrize("vendor,kw", [
    ("comodo-cwatch", {"headers": {"server": "Protected by COMODO WAF"}}),
    ("nsfocus", {"headers": {"server": "NSFocus"}}),
    ("belugacdn", {"headers": {"server": "Beluga"}}),
    ("belugacdn", {"cookies": ["beluga_request_trail=abc; path=/"]}),
    ("queue-it", {"cookies": ["QueueITAccepted-SDFrts345E-V3_ev1=x; path=/"]}),
    ("queue-it", {"cname": ["abc.queue-it.net"]}),
    ("chaitin-safeline", {"cookies": ["sl-session=abc; path=/"]}),
    ("dotdefender", {"headers": {"x-dotdefender-denied": "1"}}),
    ("airlock", {"cookies": ["al_sess=abc; path=/"]}),
    ("imunify360", {"headers": {"server": "imunify360-webshield"}}),
    # anubis: the signed-JWT cookie and its test/original-referer variants all
    # begin with the vendor's own domain in the name (near-zero collision).
    ("anubis", {"cookies": ["techaro.lol-anubis=eyJhbGciOi; Path=/"]}),
    ("anubis", {"cookies": ["techaro.lol-anubis-cookie-verification=1; Path=/"]}),
    # janusec: the proxy rewrites X-Powered-By to the literal brand, and sets a
    # brand-named session cookie on shield/OAuth responses (both root-GET visible).
    ("janusec", {"headers": {"x-powered-by": "Janusec"}}),
    ("janusec", {"cookies": ["janusec-token=MTcwYWJj; Path=/; HttpOnly"]}),
])
def test_passive_positive(vendor, kw):
    assert vendor in _names(**kw)


# --- passive negatives (look-alikes / generic) ------------------------------

@pytest.mark.parametrize("vendor,kw", [
    ("comodo-cwatch", {"headers": {"server": "nginx"}}),
    ("nsfocus", {"headers": {"server": "focus-engine"}}),
    ("belugacdn", {"headers": {"server": "Beluga-proxy-2"}}),      # anchored ^beluga$
    ("queue-it", {"cname": ["queue-it.net.evil.com"]}),
    ("queue-it", {"cookies": ["notQueueITAccepted=x"]}),
    ("airlock", {"cookies": ["album=x"]}),                          # not ^al_sess=
    ("anubis", {"cookies": ["techaro_session=x"]}),                 # not ^techaro\.lol-anubis
    ("anubis", {"cookies": ["my-techaro.lol-anubis=x"]}),           # anchored ^, no mid-string match
    ("janusec", {"headers": {"x-powered-by": "PHP/8.1.2"}}),        # ^janusec$ exact, not any X-Powered-By
    ("janusec", {"cookies": ["sessionid=abc; path=/"]}),           # generic admin cookie must NOT fire janusec
    ("dotdefender", {"headers": {"x-request-id": "abc"}}),
    # third-round audit: 'ns_[a-z]' matched dns_/mod_dns substrings in any Server
    ("netscaler", {"headers": {"server": "Apache/2.4.52 (Ubuntu) mod_dns_prefetch"}}),
    ("netscaler", {"headers": {"server": "nginx + dns_cache module"}}),
])
def test_passive_negative(vendor, kw):
    assert vendor not in _names(**kw)


def test_netscaler_real_server_still_matches():
    assert "netscaler" in _names(headers={"server": "NetScaler"})


# --- block-page (--verify) positives ----------------------------------------

@pytest.mark.parametrize("vendor,body", [
    ("imunify360", "<html>Powered by Imunify360</html>"),
    ("chaitin-safeline", "<html>Request blocked by Chaitin SafeLine Web Application Firewall</html>"),
    ("dotdefender", "<html>dotDefender Blocked Your Request</html>"),
    ("airlock", "<html>The server detected a syntax error in your request.</html>"),
    ("nemesida", "<html><div class='nemesidawaf-bt'>Suspicious activity. 403 ACCESS IS BLOCKED</div></html>"),
    ("threatx", "<html>Forbidden - ID: 0123456789abcdef0123456789abcdef</html>"),
    ("cloudbric", "<html>Your request was blocked by Cloudbric</html>"),
    ("bitninja", "<html>Security check by BitNinja</html>"),
    ("distil", "<html><form id='distilCaptchaForm'></form></html>"),
    # anubis deny page: the vendor-unique asset path, or the version line
    ("anubis", "<html><img src='/.within.website/x/cmd/anubis/static/img/reject.webp'></html>"),
    ("anubis", "<html><p>This website is running Anubis version v1.29.1.</p></html>"),
    # janusec default 403 block page carries the brand gateway string
    ("janusec", "<html><h1>JANUSEC</h1>Reason: XSS Attack, Policy ID: 3, by Janusec Application Gateway</html>"),
    # bunkerweb default error.html / antibot interstitial carry brand-unique utm strings
    ("bunkerweb", "<html><a href='https://www.bunkerweb.io/?utm_campaign=self&utm_source=bwerror'>BunkerWeb</a></html>"),
    ("bunkerweb", "<html><a href='https://www.bunkerweb.io/?utm_campaign=self&utm_source=bwantibot'>BunkerWeb</a></html>"),
])
def test_block_positive(vendor, body):
    got = _block(body)
    assert got and got["vendor"] == vendor


# --- block-page negatives ---------------------------------------------------

def test_block_negative_healthy_body():
    assert _block("<html><body>Welcome to our shop</body></html>", "HTTP/1.1 200 OK") is None


def test_block_bunkerweb_bare_mention_does_not_match():
    # collision: a blog/doc page that merely NAMES BunkerWeb (no utm tracking
    # string) must NOT be reported as a BunkerWeb block page.
    body = "<html><body>We deployed BunkerWeb last week; here is our review.</body></html>"
    assert _block(body, "HTTP/1.1 403 Forbidden") is None


@pytest.mark.parametrize("body", [
    # a generic admin/auth block page must NOT be attributed to Nemesida
    "<html>Access to the site is blocked by the administrator. Contact IT.</html>",
    "<html>Your session expired; access to the site is blocked until re-login.</html>",
    # a plain 403 must not be ThreatX
    "<html><title>403 Forbidden</title><body>Forbidden</body></html>",
    # a generic "request was blocked" page is none of the new vendors
    "<html>Your request was blocked for security reasons.</html>",
])
def test_block_negative_generic_pages(body):
    assert _block(body) is None


def test_threatx_does_not_fire_on_generic_request_id_header():
    # X-Request-Id is generic (Rails/Envoy/Heroku); must not imply ThreatX
    assert "threatx" not in _names(headers={"x-request-id": "abc"})


def test_distil_is_an_imperva_product_not_a_rival_edge():
    from w4f.vendors import VENDORS
    assert VENDORS["distil"].get("product_of") == ["imperva"]


def test_aws_waf_awsalb_cookie_is_case_insensitive_and_gated():
    """Trap #13 regression: AWS ALB stickiness cookies are UPPERCASE
    (AWSALB/AWSALBCORS/AWSALBAPP). A lowercase case-sensitive pattern matched
    none of them (ships, never fires). The cookie is load-bearing only behind
    the WAF `requires` gate, so it must corroborate when gated and stay silent
    when not (no false positive from a bare ALB stickiness cookie)."""
    gate = {"server": "x", "x-amz-id": "abc"}  # satisfies `requires`
    for ck in ("AWSALB", "AWSALBCORS", "AWSALBAPP", "awsalb"):
        assert "aws-waf" in _names(headers=gate, cookies=[ck + "=xyz; Path=/"]), ck
    # ungated: a bare ALB cookie must NOT attribute aws-waf
    assert "aws-waf" not in _names(headers={"server": "nginx"},
                                   cookies=["AWSALB=xyz; Path=/"])


@pytest.mark.parametrize("server,vendor,should_match", [
    # Server-token signatures must anchor: a short vendor token must not match a
    # non-vendor Server string that merely CONTAINS it (case-insensitive substring).
    ("kong/3.4.0", "kong", True), ("hongkong-lb/1.0", "kong", False), ("KingKong-Proxy", "kong", False),
    ("stgw", "tencent-gateway", True), ("fastgw/2.0", "tencent-gateway", False),
    ("tlb", "bytedance", True), ("Hotlbox/1.0", "bytedance", False), ("my-tlb-cache", "bytedance", False),
    ("gws", "google-gfe", True), ("ESF", "google-gfe", True), ("MyESFServer", "google-gfe", False),
    # NOYB is a generic server-mask, not ModSecurity-exclusive — must not attribute.
    ("mod_security", "modsecurity", True), ("NOYB", "modsecurity", False),
])
def test_server_token_over_breadth(server, vendor, should_match):
    hit = vendor in _names(headers={"server": server})
    assert hit is should_match, f"{server!r} vs {vendor}: expected {should_match}"
