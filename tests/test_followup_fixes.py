"""Regressions for the 0.36.0 follow-up: pin caveat evidence, unconfirmed edges,
origin ranges in bypass detection, and connect-time redirect guarding."""

import datetime
import socket

import pytest

from w4f import exposure, scanner
from w4f.attribution import attribute
from w4f.report import html_doc, sarif_doc
from w4f.vendors import vendor_nets

PUBLIC_IP = "45.33.0.1"          # routable, in no edge or origin range
EDGE_IP = "104.18.0.10"          # cloudflare


def _scan(headers=None, ips=(PUBLIC_IP,), ptr=(), **extra):
    r = {"host": "www.example.com", "hostport": "www.example.com:443",
         "ips": list(ips), "ptr": list(ptr), "cname": [], "error": None,
         "tls": {"tls_version": "TLSv1.3",
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers or {}}}, **extra}
    r["verdict"] = scanner.fingerprint(r)
    r["attribution"] = attribute(r)
    r["exposure"] = exposure.assess(r)
    return r


# --- unverified pin -------------------------------------------------------

def _cert(org, public):
    return {"issuer_org": org, "issuer": f"organizationName={org}",
            "subject": "commonName=www.example.com", "publicly_issued": public}


def test_gateway_sharing_a_public_ca_name_is_caught_and_attributes_nothing():
    gw = _cert("Cloudflare, Inc.", False)
    assert scanner.pin_trust_warning(gw, True)
    r = _scan(cert=gw, chain_verified=True)
    assert "cloudflare" not in {m["vendor"] for m in r["verdict"]}


def test_genuine_vendor_cert_still_attributes_and_is_not_warned():
    real = _cert("Cloudflare, Inc.", True)
    assert scanner.pin_trust_warning(real, True) is None
    r = _scan(cert=real, chain_verified=True)
    assert "cloudflare" in {m["vendor"] for m in r["verdict"]}


def test_unlisted_public_ca_is_not_warned():
    assert scanner.pin_trust_warning(_cert("Some Regional Public CA", True), True) is None


@pytest.mark.parametrize("kind,expected", [("none", False), ("policy", True), ("sct", True),
                                           ("private-policy", False)])
def test_publicly_issued_reads_the_certificate(kind, expected):
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "www.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9)))
    oid = x509.ObjectIdentifier
    if kind == "sct":
        # an empty SCT list: valid encoding, and only its presence matters
        b = b.add_extension(x509.UnrecognizedExtension(
            oid("1.3.6.1.4.1.11129.2.4.2"), b"\x04\x02\x00\x00"), False)
    elif kind != "none":
        pol = "2.23.140.1.2.1" if kind == "policy" else "1.3.6.1.4.1.99999.1"
        b = b.add_extension(x509.CertificatePolicies(
            [x509.PolicyInformation(oid(pol), None)]), False)
    der = b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    assert scanner._parse_cert(der)["publicly_issued"] is expected


def test_caveat_reaches_html_and_sarif():
    r = _scan(pin_caveat="issuer <x> is not public")
    page = html_doc([r])
    assert "UNVERIFIED-PIN" in page and "&lt;x&gt;" in page
    assert "is not public" in sarif_doc([r])


# --- unconfirmed edge is not DIRECT ---------------------------------------

def test_contradicted_header_is_unverified_not_direct():
    r = _scan({"server": "cloudflare"})
    assert r["attribution"]["header_mismatch"] == "cloudflare"
    assert r["exposure"]["exposure"] == exposure.EDGE_UNVERIFIED


def test_contradicted_header_on_a_raw_origin_is_exposed():
    r = _scan({"server": "cloudflare"}, ptr=["x.secureserver.net"])
    assert r["exposure"]["exposure"] == exposure.ORIGIN_EXPOSED


def test_weak_tie_is_unverified_and_names_the_candidates():
    r = _scan({"x-served-by": "cache-x", "x-amz-cf-id": "abc"})
    assert r["attribution"]["state"] == "UNKNOWN"
    assert r["exposure"]["exposure"] == exposure.EDGE_UNVERIFIED
    assert "fastly" in r["exposure"]["reason"]


def test_no_edge_evidence_is_still_direct():
    assert _scan({"server": "nginx"})["exposure"]["exposure"] == exposure.DIRECT


# --- origin ranges --------------------------------------------------------

def test_origin_range_is_a_bypass_not_an_edge():
    oci = str(next(n for n in vendor_nets("oracle-cloud") if n.version == 4)[1])
    r = _scan({"cf-ray": "x"}, ips=[EDGE_IP, oci])
    assert r["exposure"]["exposure"] == exposure.PROTECTED
    assert r["exposure"]["origin_candidates"][0]["ips"] == [oci]


def test_unknown_neighbour_ip_is_not_accused():
    assert "origin_candidates" not in _scan({"cf-ray": "x"}, ips=[EDGE_IP, PUBLIC_IP])["exposure"]


# --- redirect guard -------------------------------------------------------

def test_shared_address_space_is_internal():
    assert scanner._is_internal_literal("100.64.0.1")
    assert scanner._is_internal_literal("::ffff:127.0.0.1")


def _redirecting(monkeypatch, tls_server, lookups):
    """http_get against a 'public' host redirecting to rebind.example, whose
    successive DNS answers are `lookups`. Returns (result, inner server hits)."""
    outer = tls_server(status="HTTP/1.1 302 Found",
                       headers=["Location: https://rebind.example/admin"])
    dialled = []
    real_connect, real_gai = scanner._connect, socket.getaddrinfo

    class Peer(socket.socket):
        def getpeername(self):
            return (PUBLIC_IP, 443)

    def connect(address, timeout, **kw):
        if address[0] == "pub.example":
            s = real_connect(("127.0.0.1", outer.port), timeout)
            return Peer(fileno=s.detach())
        dialled.append(address[0])
        return real_connect(address, timeout, **kw)

    answers = iter(lookups)

    def gai(host, *a, **k):
        if host == "rebind.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), 443))]
        if host == "pub.example":        # a hostile extra internal A record
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
                    for ip in (PUBLIC_IP, "127.0.0.1")]
        return real_gai(host, *a, **k)

    monkeypatch.setattr(scanner, "_connect", connect)
    monkeypatch.setattr(scanner.socket, "getaddrinfo", gai)
    return scanner.http_get("pub.example", 443, "/", 3.0), dialled


def test_extra_internal_record_does_not_disarm_the_guard(monkeypatch, tls_server):
    out, dialled = _redirecting(monkeypatch, tls_server, ["127.0.0.1"])
    assert "redirect to internal address refused" in out["status"]
    assert dialled == []


def test_rebinding_between_check_and_connect_is_refused(monkeypatch, tls_server):
    out, dialled = _redirecting(monkeypatch, tls_server, [PUBLIC_IP, "127.0.0.1"])
    assert dialled == ["rebind.example"]          # passed the check, refused at dial
    assert "redirect to internal address refused" in out["status"]
    assert out["final_host"] == "pub.example"
