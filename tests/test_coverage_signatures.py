"""Signatures and published ranges added in 0.1.46: positives, negatives, collisions."""

import ipaddress

import pytest

from w4f import attribution as ATT
from w4f.attribution import attribute
from w4f.scanner import fingerprint
from w4f.vendors import VENDORS


def _host(headers=None, cookies=None, ptr=None, cname=None, ips=None):
    r = {
        "host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
        "ips": ips or ["192.0.2.10"], "cname": cname or [], "ptr": ptr or [], "error": None,
        "tls": {"tls_version": "TLSv1.3", "mtls": False, "http": {
            "status": "HTTP/1.1 200 OK", "headers": headers or {},
            "set-cookie-list": cookies or []}},
    }
    r["verdict"] = fingerprint(r)
    return r


def _names(**kw):
    return [m["vendor"] for m in _host(**kw)["verdict"]]


def H(name, value):
    return {"headers": {name: value}}


def C(name):
    return {"cname": [name]}


def IP(addr):
    return {"ips": [addr]}


POSITIVE = [
    ("cdn77", H("server", "CDN77-Turbo")),
    ("cdn77", H("x-77-pop", "singaporeSG")),
    ("cdn77", C("1234567890.rsc.cdn77.org")),
    ("cdn77", IP("79.127.235.10")),
    ("cachefly", H("server", "CFS 1124")),
    ("cachefly", H("x-cf-reqid", "abc")),
    ("cachefly", C("rvip1.ap.cachefly.net")),
    ("merlin-cdn", H("server", "MerlinCDN")),
    ("merlin-cdn", H("via", "HTTP/2.0 Merlin CDN")),
    ("merlin-cdn", C("abc.merlincdn.net")),
    ("netlify", H("server", "Netlify")),
    ("netlify", H("x-nf-request-id", "01ABC")),
    ("netlify", H("cache-status", '"Netlify Edge"; hit')),
    ("netlify", C("my-site.netlify.app")),
    ("netlify", C("example.netlifyglobalcdn.com")),
    ("github-pages", C("example.github.io")),
    ("github-pages", IP("185.199.108.153")),
    ("heroku", H("server", "Heroku")),
    ("heroku", H("via", "1.1 heroku-router, 1.1 varnish")),
    ("heroku", H("via", "1.1 vegur")),
    ("heroku", C("example.herokudns.com")),
    ("fly-io", H("server", "Fly/4477299af (2026-12-18)")),
    ("fly-io", H("fly-request-id", "01ABC-sin")),
    ("fly-io", H("via", "2 fly.io, 2 fly.io")),
    ("fly-io", C("example.fly.dev")),
    ("fly-io", IP("66.241.124.10")),
    ("fly-io", IP("2a09:8280:1::1:2654")),   # Fly serves its edge over IPv6
    ("fly-io", {"ptr": ["ip-192-0-2-10.customer.flyio.net"]}),
    ("framer", C("example.framer.app")),
    ("kinsta", C("example.kinsta.cloud")),
    ("acquia", C("example.prod.acquia-sites.com")),
    ("platform-sh", C("main-abc.eu-5.platformsh.site")),
    ("azure-frontdoor", C("s-0005.dual-s-msedge.net")),
    ("render", H("rndr-id", "abc")),
    ("render", H("x-render-origin-server", "Render")),
    ("render", C("example.onrender.com")),
    ("render", IP("216.24.57.1")),
    ("railway", H("server", "railway-hikari")),
    ("railway", H("x-railway-edge", "sin1")),
    ("railway", C("abc.up.railway.app")),
    ("railway", IP("69.46.46.46")),
    ("shopify", H("powered-by", "Shopify")),
    ("shopify", H("shopify-complexity-score", "90")),
    ("shopify", {"cookies": ["_shopify_essential=x; path=/"]}),
    ("shopify", C("shops.myshopify.com")),
    ("shopify", IP("23.227.38.65")),
    ("webflow", H("x-wf-region", "us-east-1")),
    ("webflow", C("cdn.webflow.com")),
    ("webflow", C("proxy-ssl-geo-2.webflow.com")),
    ("webflow", IP("198.202.211.1")),
    ("framer", H("server", "Framer/e134670")),
    ("framer", H("framer-site-id", "abc")),
    ("framer", IP("31.43.161.6")),
    ("pantheon", H("x-pantheon-styx-hostname", "styx-us-a-1")),
    ("pantheon", C("live-example.pantheonsite.io")),
    ("pantheon", IP("23.185.0.4")),
    ("wpengine", H("x-powered-by", "WP Engine")),
    ("wpengine", C("abc.wpeproxy.com")),
    ("wpengine", C("example.wpenginepowered.com")),
    ("wpengine", IP("141.193.213.20")),
    ("kinsta", H("x-kinsta-cache", "HIT")),
    ("kinsta", H("ki-edge", "v=28")),
    ("wordpress-com", H("x-ac", "18.sin _atomic_bur MISS")),
    ("wordpress-com", IP("192.0.78.24")),
    ("platform-sh", H("x-platform-cluster", "abc-main-xyz")),
    ("acquia", H("x-ah-environment", "prod")),
    ("google-cloud", {"ptr": ["10.2.0.192.bc.googleusercontent.com"]}),
    ("google-cloud", H("via", "1.1 google, 1.1 varnish")),
    # new evidence for signatures that already existed
    ("cloudflare", IP("173.245.48.1")),
    ("fastly", IP("167.82.49.55")),
    ("fastly", IP("2a04:4e42::1")),
    ("fastly", C("www-example.fastly-edge.com")),
    ("aws-cloudfront", IP("2600:9000:2000::1")),
    ("aws-global-accelerator", IP("75.2.60.5")),
    ("imperva", IP("131.125.128.1")),
    ("arvancloud", IP("185.143.232.200")),
    ("azure-frontdoor", IP("13.107.246.40")),
    ("azure-frontdoor", H("x-msedge-ref", "Ref A: 1 Ref B: 2")),
    ("azure-frontdoor", C("part-0017.t-0009.t-msedge.net")),
    ("vercel", C("cname.vercel-dns.com")),
    ("vercel", C("0123456789abcdef.vercel-dns-013.com")),
    ("vercel", IP("76.76.21.21")),
    ("squarespace", IP("198.185.159.144")),
    ("wordpress-vip", IP("192.0.66.2")),
    ("pepyaka", H("x-wix-request-id", "1.2")),
    ("pepyaka", IP("185.230.63.107")),
    ("gcore", H("x-id", "sg1-hw-edge-gc63")),
    ("keycdn", C("example-1.kxcdn.com")),
    ("kakao", C("example.kgns3.com")),
    ("aliyun", C("www.example.com.w.cdngslb.com")),
    ("aliyun", H("ali-swift-global-savetime", "1798645684")),
    ("jd-cloud", H("x-jdcloud-requestid", "ab1176ed-ddbe-4194")),
    ("jd-cloud", H("server", "Jdcloud-FE")),
    ("jd-cloud", C("www.example.com.jcloudlb.com")),
    ("oracle-cloud", IP("40.233.0.1")),
    ("oracle-cloud", IP("134.70.200.5")),
    ("ovh", {"ptr": ["vps-db6dbcac.vps.ovh.net"]}),
    ("hetzner", {"ptr": ["static.1.113.0.203.clients.your-server.de"]}),
    ("linode", {"ptr": ["203-0-113-9.ip.linodeusercontent.com"]}),
    ("linode", {"ptr": ["li999-99.members.linode.com"]}),
    ("vultr", {"ptr": ["45-32-100-50.vultrusercontent.com"]}),
    ("vultr", {"ptr": ["108.61.100.50.choopa.net"]}),
    ("scaleway", {"ptr": ["50-100-15-51.instances.scw.cloud"]}),
    ("contabo", {"ptr": ["vmi3072597.contaboserver.net"]}),
    ("leaseweb", {"ptr": ["hosted-by.leaseweb.com"]}),
]

NEGATIVE = [
    ("jd-cloud", H("x-notjdcloud-id", "1")),
    ("oracle-cloud", IP("45.33.0.1")),
    ("oracle-cloud", IP("8.8.8.8")),
    ("ovh", {"ptr": ["myovh.net.example.org"]}),
    ("ovh", {"ptr": ["notovh.net"]}),
    ("hetzner", {"ptr": ["x.your-server.de.attacker.com"]}),
    ("linode", {"ptr": ["linodeusercontent.com.evil.org"]}),
    ("vultr", {"ptr": ["vultrusercontent.com.evil.org"]}),
    ("vultr", {"ptr": ["choopa.net.evil.org"]}),
    ("scaleway", {"ptr": ["x.scw.cloud.attacker.com"]}),
    ("contabo", {"ptr": ["contaboserver.net.evil.org"]}),
    ("leaseweb", {"ptr": ["x.leaseweb.com.attacker.com"]}),
    ("cdn77", H("server", "my-cdn77-proxy")),
    ("cdn77", IP("79.127.236.10")),
    ("cachefly", H("server", "CFS-Gateway")),
    ("cachefly", H("cf-ray", "abc")),
    ("merlin-cdn", H("server", "Merlin")),
    ("netlify", H("server", "netlify-cms-proxy")),
    ("netlify", C("netlify.app.example.org")),
    ("github-pages", H("server", "GitHub.com")),      # github.com itself
    ("github-pages", H("x-github-request-id", "1")),
    ("github-pages", IP("185.199.108.10")),           # same /24, not Pages
    ("heroku", H("via", "1.1 varnish")),
    ("fly-io", H("server", "flywheel/5")),
    ("fly-io", IP("66.241.128.1")),
    ("render", IP("216.24.58.1")),
    ("render", H("x-render", "1")),
    ("kinsta", H("x-cache", "HIT")),
    ("kinsta", C("kinsta.cloud.example.org")),
    ("acquia", H("x-environment", "prod")),
    ("acquia", C("acquia-sites.com.example.org")),
    ("platform-sh", H("x-platform", "web")),
    ("platform-sh", C("platformsh.site.example.org")),
    ("squarespace", IP("198.185.160.1")),
    ("pepyaka", IP("185.230.64.1")),
    ("pepyaka", H("x-request-id", "1.2")),
    ("wordpress-vip", IP("192.0.78.24")),
    ("wordpress-vip", H("x-powered-by", "WordPress")),
    ("keycdn", C("notkxcdn.com")),
    ("fastly", C("notfastly-edge.com")),
    ("aliyun", C("acdngslb.com")),
    ("kakao", C("x.kgns3.com.example.org")),
    ("vercel", C("x.vercel-dns.com.example.org")),
    ("azure-frontdoor", C("evil-msedge.net")),
    ("fly-io", {"ptr": ["flyio.net.example.org"]}),
    ("railway", H("server", "fast-railway-proxy")),
    ("shopify", H("powered-by", "NotShopify")),
    ("shopify", IP("23.227.40.1")),
    ("webflow", C("webflow.com.example.org")),
    ("framer", H("server", "Reframer/1")),
    ("pantheon", IP("23.185.1.4")),
    ("wpengine", C("wpengine.com.example.org")),
    ("wordpress-com", H("x-ac", "yes")),
    ("wordpress-com", IP("192.0.66.2")),              # that is VIP
    ("google-cloud", H("via", "1.1 google-proxy.example.org")),
    ("google-gfe", {"ptr": ["10.2.0.192.bc.googleusercontent.com"]}),
    ("vercel", C("vercel.app.example.org")),
    ("azure-frontdoor", C("example.trafficmanager.net")),
    ("gcore", H("x-id", "sinf11-hw-edge-or0001")),    # same software, other operator
    ("gcore", H("x-id", "42")),
    ("fastly", IP("146.75.200.1")),                   # outside the published /17
    ("aws-global-accelerator", IP("3.33.0.10")),
    ("aliyun", H("via", "ens-cache8.l2id3[0,0,200-0,H]")),
]


def _id(case):
    return f"{case[0]}-{next(iter(case[1]))}-{str(next(iter(case[1].values())))[:40]}"


@pytest.mark.parametrize("vendor,signal", POSITIVE, ids=map(_id, POSITIVE))
def test_signal_names_the_vendor(vendor, signal):
    assert vendor in _names(**signal)


@pytest.mark.parametrize("vendor,signal", NEGATIVE, ids=map(_id, NEGATIVE))
def test_lookalike_does_not(vendor, signal):
    assert vendor not in _names(**signal)


def _att(**kw):
    return attribute(_host(**kw))


def _related(att):
    return [c["vendor"] for c in att["related"]]


GA_PTR = "0123456789abcdef.awsglobalaccelerator.com"


def test_netlify_beats_the_network_it_runs_on():
    att = _att(headers={"server": "Netlify"}, ips=["75.2.60.5"], ptr=[GA_PTR])
    assert att["vendor"] == "netlify" and _related(att) == ["aws-global-accelerator"]


def test_vercel_on_global_accelerator_is_not_ambiguous():
    att = _att(headers={"server": "Vercel"}, ptr=[GA_PTR],
               ips=["76.76.21.21", "2600:9000:a400::1"])
    assert att["vendor"] == "vercel" and _related(att) == ["aws-global-accelerator"]


def test_global_accelerator_alone_is_still_named():
    assert _att(ips=["75.2.60.5"])["vendor"] == "aws-global-accelerator"


@pytest.mark.parametrize("vendor,ip,header", [
    ("shopify", "23.227.38.65", ("powered-by", "Shopify")),
    ("webflow", "198.202.211.1", ("x-wf-region", "us-east-1")),
    ("wpengine", "141.193.213.20", ("x-powered-by", "WP Engine")),
])
def test_platform_behind_cloudflare_headers(vendor, ip, header):
    att = _att(ips=[ip], headers={"server": "cloudflare", "cf-ray": "a", header[0]: header[1]})
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == vendor


@pytest.mark.parametrize("vendor,ip", [("github-pages", "185.199.108.153"),
                                       ("pantheon", "23.185.0.4")])
def test_platform_behind_fastly_headers(vendor, ip):
    att = _att(ips=[ip], headers={"x-served-by": "cache-sin-1-SIN", "via": "1.1 varnish"})
    assert att["vendor"] == vendor


@pytest.mark.parametrize("header", ["x-ah-environment", "x-platform-cluster",
                                    "x-kinsta-cache"])
def test_hosting_never_competes_with_the_cdn_in_front(header):
    att = _att(headers={"server": "cloudflare", header: "x"})
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == "cloudflare"
    assert len(att["layers"]) == 1


GA = {"ips": ["15.197.167.90"], "ptr": [GA_PTR]}


@pytest.mark.parametrize("other", ["x-vercel-id", "cf-ray", "x-kong-proxy-latency"])
def test_passed_along_header_does_not_undo_network_evidence(other):
    att = _att(headers={"server": "Netlify", other: "x"}, **GA)
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == "netlify"
    assert "aws-global-accelerator" in _related(att)


def test_platform_header_alone_does_not_displace_the_network():
    att = _att(headers={"server": "nginx", "x-vercel-id": "x"}, **GA)
    assert att["vendor"] == "aws-global-accelerator" and att["score"] == 45
    assert _related(att) == ["vercel"]


def test_two_platforms_on_one_network_leave_the_network():
    att = _att(headers={"server": "Netlify"}, cname=["x.vercel-dns.com"], **GA)
    assert att["vendor"] == "aws-global-accelerator"
    assert sorted(_related(att)) == ["netlify", "vercel"]


def test_weak_carrier_does_not_hide_well_evidenced_platforms():
    kw = {"ips": ["23.227.38.65"], "cname": ["x.onrender.com", "shops.myshopify.com"]}
    for headers in ({"powered-by": "Shopify"}, {"powered-by": "Shopify", "cf-ray": "a"}):
        assert _att(headers=headers, **kw)["vendor"] == "shopify"
    att = _att(ips=["23.227.38.65", "198.202.211.1"], headers={"cf-ray": "a"})
    assert att["state"] == ATT.STATE_AMBIGUOUS
    assert {c["vendor"] for c in att["candidates"]} == {"shopify", "webflow"}


def test_supported_platform_and_strong_rival_are_ambiguous():
    att = _att(headers={"server": "Netlify"}, ips=["75.2.60.5", "104.16.0.10"], ptr=[GA_PTR],
               cname=["x.cdn.cloudflare.net"])
    assert att["state"] == ATT.STATE_AMBIGUOUS
    assert {c["vendor"] for c in att["candidates"]} == {"netlify", "cloudflare"}


@pytest.mark.parametrize("platform,header", [
    ("webflow", "x-wf-region"), ("render", "x-render-origin-server"),
    ("shopify", "shopify-complexity-score")])
@pytest.mark.parametrize("ip", ["104.16.0.10", "192.0.2.10"])
def test_platform_header_behind_cloudflare_is_not_a_tie(platform, header, ip):
    att = _att(ips=[ip], headers={"cf-ray": "a", header: "x"})
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == "cloudflare"
    assert _related(att) == [platform] and att["alternatives"] == []


def test_framer_on_global_accelerator():
    att = _att(ips=["52.223.52.2"], ptr=[GA_PTR], headers={"server": "Framer/1"})
    assert att["vendor"] == "framer" and _related(att) == ["aws-global-accelerator"]


def test_weak_tie_is_unknown_in_every_output():
    import json

    from w4f import report
    r = _host(headers={"server": "cloudflare", "x-kong-proxy-latency": "3"})
    r["attribution"] = attribute(r)
    assert r["attribution"]["state"] == ATT.STATE_UNKNOWN
    row = report.fmt_summary_table([r]).splitlines()[1]
    assert "unknown" in row and "cloudflare" not in row and "kong" not in row
    assert "cloudflare" in report.fmt_compact_block(r)
    text = "\n".join(report._analysis_sections(r["attribution"], r))
    assert "too close" in text and "kong" in text and "no signature matched" not in text
    md = report.md_doc([dict(r, resolved={"ips": r["ips"]})])
    assert "unknown, weak matches" in md and "edge unknown" in md
    from w4f.cli import display_order
    known = _host(ips=["23.227.38.65"])
    known["hostport"] = "z.example.com:443"
    assert display_order([r, known], "edge") == [known, r]
    s = json.loads(report.sarif_doc([r]))["runs"][0]["results"][0]
    assert s["ruleId"] == "w4f/unknown-edge" and s["level"] == "note"


def test_references_are_validated():
    from w4f.signatures import SignatureError, validate_references
    for bad in ({"a": {"runs_on": ["b"]}},
                {"a": {"runs_on": ["b"]}, "b": {"runs_on": ["a"]}},
                {"a": {"product_of": ["b"]}, "b": {"runs_on": ["c"]}, "c": {}}):
        with pytest.raises(SignatureError):
            validate_references(bad)
    validate_references(VENDORS)


def test_github_pages_gate_uses_the_same_ranges():
    rules = VENDORS["github-pages"]
    gate = [s for s in rules["requires"] if s["kind"] == "netblock"]
    assert gate[0]["nets"] == rules["nets"]


def test_ranges_are_valid_and_not_absurdly_wide():
    for name, rules in VENDORS.items():
        for net in map(ipaddress.ip_network, rules.get("nets", [])):
            assert net.is_global, f"{name}: {net} is not public"
            assert net.prefixlen >= (10 if net.version == 4 else 29), f"{name}: {net} is too wide"


def test_runs_on_points_at_real_vendors():
    for name, rules in VENDORS.items():
        for other in rules.get("runs_on", []):
            assert other in VENDORS and "runs_on" not in VENDORS[other], name


def test_unresolvable_host_still_gets_an_attribution(monkeypatch):
    from w4f import scanner
    monkeypatch.setattr(scanner, "resolve", lambda h: {"ips": [], "cname": [], "ptr": []})
    r = scanner.probe_one("nope.example.com", "/", 1, True)
    assert r["attribution"]["state"] == ATT.STATE_ERROR


def test_vercel_behind_customer_cloudflare_is_cloudflare_edge():
    # a Vercel site a customer put behind their own Cloudflare (cf-ray + vercel
    # origin headers) -> Cloudflare is the edge, Vercel the related origin, not
    # a weak-tie UNKNOWN
    att = _att(ips=["203.0.113.9"],
               headers={"server": "cloudflare", "cf-ray": "abc",
                        "x-vercel-id": "sin1::x", "x-vercel-cache": "HIT"})
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == "cloudflare"
    assert "vercel" in [c["vendor"] for c in att["related"]]


class TestAwsApiGatewayAndSection:
    """aws-apigateway + section (gap analysis, 0.31.0). Passive, specific,
    non-colliding; API Gateway is an origin LAYER so it can't mask a CDN edge."""

    def test_apigateway_rest_extended_request_id(self):
        assert "aws-apigateway" in _names(headers={"x-amz-apigw-id": "Ab3CdEf="})

    def test_apigateway_http_api_request_id(self):
        assert "aws-apigateway" in _names(headers={"apigw-requestid": "Nk2p-xyz"})

    def test_apigateway_ignores_shared_overridable_amzn_request_id(self):
        # x-amzn-RequestId is client-overridable and shared with Lambda function
        # URLs and other AWS services — it must NOT attribute API Gateway
        assert "aws-apigateway" not in _names(headers={"x-amzn-requestid": "a-uuid"})

    def test_apigateway_is_an_origin_layer_under_cloudfront(self):
        # trap #12: an edge-optimized REST API sits behind CloudFront; the edge
        # must stay CloudFront with API Gateway as a layer, never dragged UNKNOWN
        att = _att(headers={"x-amz-cf-id": "cfid",
                            "via": "1.1 d111.cloudfront.net (CloudFront)",
                            "x-amz-apigw-id": "apg1"}, ips=["3.168.0.66"])
        assert att["state"] == ATT.STATE_ATTRIBUTED
        assert att["vendor"] == "aws-cloudfront"
        assert "aws-apigateway" in [l["vendor"] for l in att["layers"]]

    def test_apigateway_http_api_is_also_a_layer_under_cloudfront(self):
        # the HTTP-API header (apigw-requestid) routes through the same origin
        # layer path as REST, so it too must not mask the CloudFront edge
        att = _att(headers={"x-amz-cf-id": "cfid",
                            "via": "1.1 d111.cloudfront.net (CloudFront)",
                            "apigw-requestid": "Nk2p-xyz"}, ips=["3.168.0.66"])
        assert att["vendor"] == "aws-cloudfront"
        assert "aws-apigateway" in [l["vendor"] for l in att["layers"]]

    def test_apigateway_alone_is_the_primary_origin(self):
        # a direct execute-api host (no edge in front): API Gateway is primary
        att = _att(headers={"apigw-requestid": "xyz"}, ips=["198.51.100.7"])
        assert att["vendor"] == "aws-apigateway" and att["role"] == "origin"

    def test_section_io_id_response_header(self):
        assert "section" in _names(headers={"section-io-id": "1-2-3abcDEF"})

    def test_section_and_apigateway_negative_on_plain_host(self):
        names = _names(headers={"server": "nginx", "x-amzn-requestid": "u"})
        assert "section" not in names and "aws-apigateway" not in names
