"""Delegation-signal (CNAME/PTR) anchoring: a vendor domain must match only as a
proper domain suffix, never as a bare substring. Guards the substring-FP class found
in the 2026-12-31 delegation audit — e.g. `cloudfront.net` matching `notcloudfront.net`
or `cloudfront.net.evil.com`, or bare `edgeone` matching `stoneedgeonetwork.com`.
Each attack is a misattribution (the worst error), so a false POSITIVE here is a bug.
"""

import pytest

from w4f.scanner import fingerprint


def _hits(cname=None, ptr=None):
    r = {"ips": ["203.0.113.9"], "cname": [cname] if cname else [],
         "ptr": [ptr] if ptr else [],
         "tls": {"http": {"headers": {"server": "zzz"}, "set-cookie-list": []}, "cert": {}}}
    return {m["vendor"] for m in fingerprint(r)}


# (vendor, a real CNAME that MUST match, [attack strings that must NOT match])
CNAME_CASES = [
    ("aws-cloudfront", "d111abcdef8.cloudfront.net",
     ["notcloudfront.net", "cloudfront.net.evil.com", "prefix-cloudfront.net"]),
    ("akamai", "e1234.dscx.akamaiedge.net",
     ["xakamaiedge.com", "akamaiedge.net.evil.com", "notakamai.net"]),
    ("akamai", "a.example.com.edgekey-staging.net", []),  # -staging must still match
    ("imperva", "x.incapdns.net", ["myimpervadns.attacker.org", "incapdns.evil.com"]),
    ("bunny", "x.b-cdn.net", ["notbunnycdn.com", "b-cdn.net.evil.com"]),
    ("squarespace", "ext.squarespace.com", ["squarespace.com.evil.org", "notsquarespace.com"]),
    ("tencent-edgeone", "host.example.com.eo.dnse4.com", ["stoneedgeonetwork.com", "myedgeone.example.com"]),
    ("tencent-edgeone", "foo.cdn.dnsv1.com.cn", []),  # shared Tencent delegation must still match
    ("aws-elb", "x.us-east-1.elb.amazonaws.com", ["elb.amazonaws.com.evil.net"]),
    # sakura keys on the gslb* label (the CDN edge), NOT any *.sakura.ne.jp (which
    # is Sakura rental hosting, an origin) — so a bare hosting name must NOT match.
    ("sakura", "site-1.gslb12.sakura.ne.jp",
     ["sakura.ne.jp.evil.com", "www.customer.sakura.ne.jp"]),
    ("gcore", "x.gcdn.co", ["fakegcdn.co", "gcdn.co.evil.com"]),
    # prefix-glue leaks found in review: [a-z0-9.-]* let a glued label through; the
    # fix requires a dot-terminated label boundary (?:[a-z0-9-]+\.)*
    ("chinacache", "a.b.lxdns.com", ["notlxdns.com", "evillxdns.com"]),
    ("netease", "x.163jiasu.com", ["x163jiasu.com", "fake163jiasu.com"]),
    ("volcengine", "x.vedcdnlb.com", ["notvedcdnlb.com"]),
    ("jiasule", "x.jiasule.org", ["xjiasule.org", "notjiasule.org"]),
    ("knownsec", "x.365cyd.cn", ["x365cyd.cn", "not365cyd.cn"]),
    ("fastly", "x.fastly.net", ["notfastly.net", "myfastlylb.net"]),
    ("fastly", "z.fastly-edge.com", []),
    ("azure-frontdoor", "host.azurefd.net", ["notazurefd.net", "fooazurefd.net"]),
    # second-round anchoring (unanchored SLD alternatives still leaked lookalikes)
    ("aliyun", "foo.alicdn.com", ["evilalicdn.com", "alicdn.com.evil.example", "alicdn.community.example"]),
    ("aliyun", "x.w.alikunlun.com", ["notkunlun.com"]),   # real ali-prefixed domain must still match
    ("aliyun", "y.alikunlun.net", []),
    ("aliyun", "a.kunlungr.com", []),
    ("kakao", "a.kgslb.com", ["fakekgslb.com", "kgslb.com.evil.example", "kgslb.community"]),
    ("kakao", "b.kgns3.com", []),
    ("pepyaka", "user.wixdns.net", ["fakewixdns.net", "wixdns.network.evil", "wix.community.example"]),
    ("baidu-bfe", "www.a.shifen.com", ["evilshifen.com", "shifen.com.evil.example"]),
    ("google-cloud-run", "svc-hash.region.run.app", ["myrun.app", "run.app.evil.example"]),
    ("aws-app-runner", "id.region.awsapprunner.com", ["evilawsapprunner.com", "awsapprunner.com.evil"]),
    # third-round audit: aws-s3 lacked a trailing anchor AND missed the
    # region-less form (my-bucket.s3.amazonaws.com matched nothing).
    ("aws-s3", "my-bucket.s3.amazonaws.com",
     ["x.s3-website.amazonaws.com.evil.example", "nots3.amazonaws.com"]),
    ("aws-s3", "b.s3.us-west-2.amazonaws.com", []),
    ("aws-s3", "b.s3-website-us-east-1.amazonaws.com", []),
]

# (vendor, a real PTR that MUST match, [attack strings that must NOT match])
PTR_CASES = [
    ("akamai", "a23-45.deploy.static.akamaitechnologies.com",
     ["xakamaiy.example.com", "host.akamai-lookalike.example", "akamaitechnologies.com.evil.net"]),
    ("cloudflare", None, ["xcloudflarey.example.com"]),
    ("imperva", "203.0.113.9.ip.incapdns.net",
     ["xincapy.example.com", "vps.incapacitated-host.example", "incapdns.net.evil.example"]),
    ("tencent-edgeone", "edgeone.dnse4.com",
     ["xedgeoney.example.com", "edgeonemine.example", "dnse4.com.evil.example"]),
    ("fastly", "x.fastly.net", ["notfastly.net.evil.com"]),
    ("google-gfe", "xx-yy-zz.1e100.net", ["x1e100.net.evil.com"]),
    ("aws-global-accelerator", "x.awsglobalaccelerator.com", ["awsglobalaccelerator.com.evil.org"]),
]


@pytest.mark.parametrize("vendor,real,attacks", CNAME_CASES)
def test_cname_matches_real_rejects_substring(vendor, real, attacks):
    assert vendor in _hits(cname=real), f"{vendor} must match real CNAME {real}"
    for a in attacks:
        assert vendor not in _hits(cname=a), f"{vendor} must NOT match {a}"


@pytest.mark.parametrize("vendor,real,attacks", PTR_CASES)
def test_ptr_matches_real_rejects_substring(vendor, real, attacks):
    if real is not None:
        assert vendor in _hits(ptr=real), f"{vendor} must match real PTR {real}"
    for a in attacks:
        assert vendor not in _hits(ptr=a), f"{vendor} must NOT match {a}"


# ---- cert attribution is issuer-based, never subject-based (weight-25 FP guard) ----

def _cert_hits(issuer_org="", subject="", issuer=""):
    r = {"ips": ["203.0.113.9"], "cname": [], "ptr": [],
         "cert": {"issuer": issuer, "issuer_org": issuer_org,
                  "subject": subject, "subject_org": ""},
         "tls": {"http": {"headers": {"server": "zzz"}, "set-cookie-list": []}}}
    return {m["vendor"] for m in fingerprint(r)}


@pytest.mark.parametrize("issuer_org,subject,vendor,should", [
    # a cert ISSUED BY the vendor CA attributes the vendor (authoritative)
    ("Cloudflare, Inc.", "CN=www.customer.com", "cloudflare", True),
    ("Akamai Technologies, Inc.", "CN=www.customer.com", "akamai", True),
    # a customer cert whose SUBJECT merely contains the vendor word must NOT —
    # the subject CN is the host's own name, the subject O is customer-settable
    ("Let's Encrypt", "CN=blog.cloudflare-tips.com", "cloudflare", False),
    ("DigiCert Inc", "CN=fastly-reviews.example.com", "fastly", False),
    ("Let's Encrypt", "O=Fastly Fan Club, CN=blog.example.com", "fastly", False),
    ("Sectigo Limited", "CN=imperva-watch.example.org", "imperva", False),
])
def test_cert_attribution_is_issuer_based(issuer_org, subject, vendor, should):
    assert (vendor in _cert_hits(issuer_org=issuer_org, subject=subject)) is should
