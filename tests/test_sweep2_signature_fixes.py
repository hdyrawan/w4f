"""Coverage fixes from the second passive sweep (v0.13.0): belugacdn and
cloudbric signatures were incomplete (reported their own sites as unknown
edge), and Deno Deploy had no signature. Each signal: positive + negative."""

from w4f.scanner import fingerprint


def _probe(headers=None, cname=(), ips=("203.0.113.9",)):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": list(ips),
         "cname": list(cname), "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers or {},
                          "set-cookie-list": []}}}
    return [m["vendor"] for m in fingerprint(r)]


# --- BelugaCDN: NuCDN server build + x-beluga-* trace headers ----------------
def test_belugacdn_nucdn_build_matches():
    assert "belugacdn" in _probe({"server": "NuCDN/v2.60.10",
                                  "x-beluga-cache-status": "Miss"})


def test_belugacdn_classic_beluga_still_matches():
    assert "belugacdn" in _probe({"server": "Beluga"})  # original build


def test_belugacdn_negative():
    assert "belugacdn" not in _probe({"server": "nginx"})
    assert "belugacdn" not in _probe({"server": "nucdnx"})  # ^nucdn anchored, but no beluga header


# --- Cloudbric: passive cbricdns.com delegation CNAME -----------------------
def test_cloudbric_cname_matches():
    assert "cloudbric" in _probe(cname=["cloud.seoul1.abcd.v3-202405.cbricdns.com"])


def test_cloudbric_cname_negative():
    assert "cloudbric" not in _probe(cname=["x.notcbricdns.com"])  # boundary-anchored
    assert "cloudbric" not in _probe(cname=["foo.example.com"])


# --- Deno Deploy ------------------------------------------------------------
def test_deno_deploy_matches():
    assert "deno-deploy" in _probe({"server": "deployd", "x-deno-trace-id": "abc"})
    assert "deno-deploy" in _probe({"cache-status": "deno; hit"})
    assert "deno-deploy" in _probe(cname=["ord.vultr.prod.deno-cluster.net"])


def test_deno_deploy_negative():
    assert "deno-deploy" not in _probe({"server": "nginx"})
    assert "deno-deploy" not in _probe({"cache-status": "hit"})  # generic cache-status


# --- Azion: own delegation CNAME (resolves the azion+datadome tie on azion.com)
def test_azion_cname_matches():
    assert "azion" in _probe(cname=["32082s.ha.azioncdn.net"])


def test_azion_cname_negative():
    assert "azion" not in _probe(cname=["x.notazioncdn.net"])  # boundary-anchored
