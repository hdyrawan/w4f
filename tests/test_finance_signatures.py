"""Signatures added from the financial-sector sweep (0.1.47): F5 XC, Radware
Cloud, Hostinger, HiNet CDN, Indusface, SiteGuard. Positives, negatives,
collisions. Host names here are generic placeholders, not scan results."""

import pytest

from w4f import attribution as ATT
from w4f.attribution import attribute
from w4f.scanner import fingerprint


def _host(headers=None, cookies=None, cname=None, ptr=None, ips=None):
    r = {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
         "ips": ips or ["192.0.2.10"], "cname": cname or [], "ptr": ptr or [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False, "http": {
             "status": "HTTP/1.1 200 OK", "headers": headers or {},
             "set-cookie-list": cookies or []}}}
    r["verdict"] = fingerprint(r)
    return r


def _names(**kw):
    return [m["vendor"] for m in _host(**kw)["verdict"]]


def _att(**kw):
    r = _host(**kw); r["attribution"] = attribute(r); return r["attribution"]


def H(n, v): return {"headers": {n: v}}
def C(n): return {"cname": [n]}


POSITIVE = [
    ("f5-distributed-cloud", H("server", "volt-adc")),
    ("f5-distributed-cloud", H("x-volterra-location", "region1")),
    ("f5-distributed-cloud", C("ves-io-00000000-0000-0000-0000-000000000000.ac.vh.ves.io")),
    ("radware-cloud", C("example.v1.radwarecloud.net")),
    ("radware-cloud", {"cname": ["x.radwarecloud.io"]}),
    ("hostinger", H("server", "hcdn")),
    ("hostinger", H("x-hcdn-request-id", "abc-dci-edg")),
    ("hostinger", H("platform", "hostinger")),
    ("hostinger", C("www.site.com.cdn.hstgr.net")),
    ("hinet-cdn", H("server", "hinetcdn")),
    ("hinet-cdn", C("www-example.cdn.hinet.net")),
    ("indusface", C("www.site.com.induscdn.com")),
    ("siteguard", H("server", "siteguard")),
    ("siteguard", C("placeholder.waf.siteguardcloud.net")),
    ("radware", H("server", "rdwr")),             # on-prem Alteon/AppWall token
    ("imperva", H("x-cdn", "Imperva")),           # strengthened from incap-only
]

NEGATIVE = [
    # rdwr alone is on-prem Radware, NOT the cloud WAF
    ("radware-cloud", H("server", "rdwr")),
    ("radware-cloud", C("radwarecloud.net.example.org")),
    # bare hinet.net is Chunghwa ISP hosting, not the CDN
    ("hinet-cdn", C("host.hinet.net")),
    ("hinet-cdn", C("cdn.hinet.net.example.org")),
    # generic look-alikes
    ("f5-distributed-cloud", C("ves.io.example.org")),
    ("f5-distributed-cloud", H("x-envoy-upstream-service-time", "7")),
    ("hostinger", H("platform", "wordpress")),
    ("hostinger", H("panel", "cpanel")),
    ("indusface", C("induscdn.com.example.org")),
    ("siteguard", C("siteguardcloud.net.example.org")),
    ("radware", H("server", "nginx")),
    # rdwr header + a look-alike that embeds the cloud domain mid-name
    ("radware-cloud", {"cname": ["x.radwarecloud.net.evil.com"], "headers": {"server": "rdwr"}}),
]


@pytest.mark.parametrize("vendor,sig", POSITIVE, ids=[f"{v}-{next(iter(s))}" for v, s in POSITIVE])
def test_positive(vendor, sig):
    assert vendor in _names(**sig)


@pytest.mark.parametrize("vendor,sig", NEGATIVE, ids=[f"{v}-{next(iter(s))}-{list(s.values())[0]}" for v, s in NEGATIVE])
def test_negative(vendor, sig):
    assert vendor not in _names(**sig)


def test_f5_xc_header_alone_is_attributed_not_unknown():
    # regression: x-volterra-location (F5-exclusive) must win over a weak f5
    # TS cookie and a generic envoy header, not collapse to a weak-tie UNKNOWN.
    att = _att(headers={"x-volterra-location": "region1",
                        "x-envoy-upstream-service-time": "12"},
               cookies=["TS0188ab2f=0102abcd; path=/"])
    assert att["state"] == ATT.STATE_ATTRIBUTED
    assert att["vendor"] == "f5-distributed-cloud"


def test_f5_xc_is_distinct_from_on_prem_f5():
    assert "f5" in _names(cookies=["TS0188ab2f=0102; path=/"])   # BIG-IP unchanged
    assert "f5-distributed-cloud" not in _names(cookies=["TS0188ab2f=0102; path=/"])


def test_radware_cloud_reports_cloudfront_as_carrier():
    att = _att(cname=["example.v1.radwarecloud.net"],
               headers={"server": "rdwr", "x-amz-cf-id": "abc",
                        "via": "1.1 abc.cloudfront.net (CloudFront)"})
    assert att["vendor"] == "radware-cloud"
    assert "aws-cloudfront" in [c["vendor"] for c in att["related"]]


def test_hinet_cdn_server_token_without_cdn_cname():
    assert _att(headers={"server": "hinetcdn"})["vendor"] == "hinet-cdn"
