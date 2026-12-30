"""Edge selection: origins, add-on products, EC2 names, connect errors."""

import errno
import json
import re
import socket

import pytest

from w4f import report, scanner
from w4f import attribution as ATT
from w4f.attribution import attribute
from w4f.cli import _risk_rank
from w4f.scanner import fingerprint
from w4f.signatures import SignatureError, _validate_vendor
from w4f.vendors import VENDORS


def _host(headers=None, cookies=None, ptr=None, cname=None, ips=None, status="200 OK"):
    r = {
        "host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
        "ips": ips or ["192.0.2.10"], "cname": cname or [], "ptr": ptr or [],
        "error": None,
        "tls": {"tls_version": "TLSv1.3", "mtls": False, "http": {
            "status": f"HTTP/1.1 {status}", "headers": headers or {},
            "set-cookie-list": cookies or []}},
    }
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def _names(r):
    return [m["vendor"] for m in r["verdict"]]


EC2_REGIONAL = "ec2-192-0-2-10.eu-west-1.compute.amazonaws.com"


# --- EC2 names -------------------------------------------------------------

@pytest.mark.parametrize("ptr", [
    EC2_REGIONAL,
    "ec2-192-0-2-10.compute-1.amazonaws.com",
    "ec2-192-0-2-10.us-gov-west-1.compute.amazonaws.com",
])
def test_ec2_name_is_a_host_not_a_load_balancer(ptr):
    r = _host(ptr=[ptr])
    assert _names(r) == ["aws-ec2"]
    assert r["attribution"]["role"] == "origin"


@pytest.mark.parametrize("ptr", [
    "s3-website.eu-west-1.amazonaws.com",
    "ec2-192-0-2-10.eu-west-1.compute.amazonaws.example.org",
    "compute.example.org",
])
def test_other_names_are_not_ec2(ptr):
    assert "aws-ec2" not in _names(_host(ptr=[ptr]))


def test_load_balancer_still_found_by_cname_and_header():
    assert "aws-elb" in _names(_host(cname=["lb-1.eu-west-1.elb.amazonaws.com"]))
    r = _host(headers={"server": "awselb/2.0"}, ptr=[EC2_REGIONAL])
    assert r["attribution"]["vendor"] == "aws-elb"
    assert [x["vendor"] for x in r["attribution"]["layers"]] == ["aws-ec2"]


# --- add-on products -------------------------------------------------------

def test_cloudflare_challenge_page_is_cloudflare():
    r = _host(headers={"server": "cloudflare", "cf-ray": "abc", "cf-mitigated": "challenge"},
              cookies=["__cf_bm=x"], status="403 Forbidden")
    att = r["attribution"]
    assert att["state"] == ATT.STATE_ATTRIBUTED and att["vendor"] == "cloudflare"
    assert [x["vendor"] for x in att["related"]] == ["cloudflare-waf"]
    assert att["alternatives"] == [] and att["layers"] == []
    assert "RELATED" in "\n".join(report._analysis_sections(att, r))


def test_addon_alone_is_still_reported():
    r = _host(headers={"cf-mitigated": "challenge"})
    # `cloudflare` matches that header as well, so drop it to isolate the add-on
    r["verdict"] = [m for m in r["verdict"] if m["vendor"] == "cloudflare-waf"]
    att = attribute(r)
    assert att["vendor"] == "cloudflare-waf" and att["related"] == []


def test_aws_waf_reports_under_cloudfront():
    r = _host(headers={"x-cache": "Error from cloudfront",
                       "via": "1.1 abc.cloudfront.net (CloudFront)"}, status="403 Forbidden")
    assert r["attribution"]["vendor"] == "aws-cloudfront"
    assert [x["vendor"] for x in r["attribution"]["related"]] == ["aws-waf"]


def test_unrelated_weak_edges_still_give_unknown():
    r = _host(headers={"server": "cloudflare", "x-kong-proxy-latency": "3"})
    assert {"cloudflare", "kong"} <= set(_names(r))
    assert r["attribution"]["state"] == ATT.STATE_UNKNOWN


def test_product_of_is_validated_and_points_at_real_vendors():
    for bad in ("cloudflare", [], ["x"], [1]):
        with pytest.raises(SignatureError):
            _validate_vendor({"name": "x", "headers": {"server": "x"}, "product_of": bad})
    for name, rules in VENDORS.items():
        for parent in rules.get("product_of", []):
            assert parent in VENDORS, f"{name}: unknown parent {parent}"
            assert "product_of" not in VENDORS[parent], "add-ons must not nest"


# --- origins are not edges -------------------------------------------------

def test_weak_edge_outranks_stronger_origin():
    r = _host(headers={"server": "kong/3.4"}, ptr=[EC2_REGIONAL])
    assert r["verdict"][0]["vendor"] == "aws-ec2"     # still sorted by score
    att = r["attribution"]
    assert att["vendor"] == "kong" and att["role"] == "edge"
    assert att["evidence"][0]["category"] == "headers"
    # every renderer follows the attribution, not verdict[0]
    assert "kong" in report.fmt_summary_table([r]).splitlines()[1]
    row = dict(zip(report.CSV_HEADER, report.csv_doc([r]).splitlines()[1].split(",")))
    assert row["verdict"] == "kong" and row["role"] == "edge"
    assert _sarif(r)["ruleId"] == "w4f/kong"


def _sarif(r):
    return json.loads(report.sarif_doc([r]))["runs"][0]["results"][0]


def test_origin_only_host_is_not_shown_as_an_edge():
    r = _host(headers={"server": "nginx/1.25.3"})
    assert r["attribution"]["vendor"] == "nginx"      # JSON contract unchanged
    assert re.search(r"unknown \(nginx\)\s+-\s", report.fmt_summary_table([r]))
    assert "only the origin was recognised" in report.fmt_compact_block(r)
    rollup = report.fmt_rollup([r])
    assert "unknown" in rollup and "edges" not in rollup
    s = _sarif(r)
    assert s["ruleId"] == "w4f/unknown-edge" and s["level"] == "note"
    assert _risk_rank(r) == _risk_rank(_host())


def test_real_edge_is_not_marked_unknown():
    r = _host(headers={"server": "cloudflare"}, ips=["104.16.0.10"])
    assert "unknown" not in report.fmt_summary_table([r])
    assert _sarif(r)["ruleId"] == "w4f/cloudflare"


# --- generic headers -------------------------------------------------------

def test_generic_headers_do_not_name_a_product():
    names = _names(_host(headers={"x-cache-status": "HIT", "x-server-id": "7"}))
    assert "pepyaka" not in names and "tengine" not in names


def test_specific_headers_still_do():
    assert "pepyaka" in _names(_host(headers={"server": "Pepyaka"}))
    assert "tengine" in _names(_host(headers={"server": "Tengine"}))
    assert "tengine" in _names(_host(headers={"x-eagleeye-id": "abc"}))


# --- connect errors --------------------------------------------------------

UNREACHABLE = OSError(errno.ENETUNREACH, "Network is unreachable")
REFUSED = ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
TIMEOUT = socket.timeout("timed out")


class _FakeSocket:
    outcomes: list = []
    closed = 0

    def __init__(self, *a):
        pass

    def settimeout(self, t):
        pass

    def connect(self, addr):
        outcome = _FakeSocket.outcomes.pop(0)
        if outcome:
            raise outcome

    def close(self):
        _FakeSocket.closed += 1


@pytest.fixture
def fake_net(monkeypatch):
    def setup(*outcomes):
        _FakeSocket.outcomes, _FakeSocket.closed = list(outcomes), 0
        monkeypatch.setattr(scanner.socket, "getaddrinfo", lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443)) for _ in outcomes])
        monkeypatch.setattr(scanner.socket, "socket", _FakeSocket)
    return setup


@pytest.mark.parametrize("outcomes,expected", [
    ((TIMEOUT, UNREACHABLE), "tcp-timeout"),
    ((UNREACHABLE, TIMEOUT), "tcp-timeout"),
    ((REFUSED, UNREACHABLE), "conn-refused"),
    ((TIMEOUT, REFUSED), "conn-refused"),
    ((UNREACHABLE, UNREACHABLE), "network-unreachable"),
])
def test_connect_reports_the_most_useful_error(fake_net, outcomes, expected):
    fake_net(*outcomes)
    out = scanner.tls_probe("www.example.com", 443, "/", 1, True)
    assert scanner.classify_error(out["tls_error"]) == expected
    assert _FakeSocket.closed == len(outcomes)


def test_connect_falls_through_to_a_working_address(fake_net):
    fake_net(UNREACHABLE, None)
    assert isinstance(scanner._connect(("www.example.com", 443), 1), _FakeSocket)
    assert _FakeSocket.closed == 1
