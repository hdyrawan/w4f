"""Storage/PaaS backends are origins, not edges — so they stop masking the real
CDN/WAF edge (a live sweep found CloudFront/Cloudflare/F5 hosts reported UNKNOWN
because aws-s3 / azure-app-service tied the real edge as a rival 'cloud' edge)."""

from w4f.scanner import fingerprint
from w4f.attribution import attribute, role_of


def _r(ips=None, headers=None, cname=None, cookies=None):
    http = {"headers": headers or {}, "set-cookie-list": cookies or []}
    return {"cname": cname or [], "ips": ips or [], "tls": {"http": http}}


def _match(result, vendor):
    return next((m for m in fingerprint(result) if m["vendor"] == vendor), None)


def test_aws_s3_is_origin():
    m = _match(_r(headers={"server": "AmazonS3"}), "aws-s3")
    assert m and role_of(m) == "origin"


def test_azure_app_service_is_origin():
    m = _match(_r(cookies=["ARRAffinity=abc"]), "azure-app-service")
    assert m and role_of(m) == "origin"


def test_cloudfront_behind_s3_attributes_cloudfront_not_unknown():
    # distinctive CloudFront header + an S3 origin server string: the S3 layer
    # must not tie CloudFront into UNKNOWN — CloudFront is the edge.
    r = _r(ips=["203.0.113.5"],
           headers={"server": "AmazonS3", "x-amz-cf-id": "abc123",
                    "via": "1.1 x.cloudfront.net (CloudFront)"})
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "aws-cloudfront"
    assert a["role"] == "edge"
    assert "aws-s3" in [c["vendor"] for c in a.get("layers", [])]


def test_azurefd_belongs_to_frontdoor_not_app_service():
    # azurefd.net is Azure Front Door (edge), not App Service
    assert _match(_r(cname=["x.azurefd.net"]), "azure-app-service") is None
    fd = _match(_r(cname=["x.azurefd.net"]), "azure-frontdoor")
    assert fd and role_of(fd) == "edge"


def test_azurewebsites_still_matches_app_service():
    m = _match(_r(cname=["myapp.azurewebsites.net"]), "azure-app-service")
    assert m and role_of(m) == "origin"
