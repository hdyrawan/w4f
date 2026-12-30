"""scripts/validate.py — offline attribution cross-check. No network, ever."""
import importlib.util
import json
import pathlib

import pytest

from w4f.attribution import attribute
from w4f.scanner import fingerprint

_SRC = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "validate.py"


def _load():
    spec = importlib.util.spec_from_file_location("validate_mod", _SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _host(hp, ips, headers, cname=None):
    r = {"host": hp, "hostport": hp + ":443", "port": 443, "ips": ips,
         "cname": cname or [], "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers,
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def test_no_network_primitives_in_source():
    # The non-goals forbid whois-bulk / enrichment. The script must stay offline:
    # no socket/urllib/http client/connect in CODE (docstring mentions are fine).
    src = _SRC.read_text()
    code = "\n".join(l for l in src.splitlines()
                     if not l.lstrip().startswith("#"))
    body = code.split('"""', 2)[-1]   # drop the module docstring
    for bad in ("import socket", "urllib", "http.client", "requests",
                "create_connection", "getaddrinfo", "whois.cymru"):
        assert bad not in body, bad


def test_strong_backed_host_is_clean():
    v = _load()
    h = _host("cf", ["104.18.0.10"], {"server": "cloudflare", "cf-ray": "x"})
    assert h["attribution"]["basis"] and "netblock" in h["attribution"]["basis"]
    assert v.consistency(h) == ("", "")


def test_header_only_attribution_is_weak():
    v = _load()
    h = _host("w", ["203.0.113.5"], {"server": "nginx", "x-sucuri-id": "abc"})
    flag, _ = v.consistency(h)
    assert flag == "WEAK-ONLY"


def test_owner_family_and_family_mapping():
    v = _load()
    assert v.owner_family("CLOUDFLARENET - Cloudflare, Inc.") == "cloudflare"
    assert v.owner_family("FASTLY - Fastly, Inc.") == "fastly"
    assert v.owner_family("COMCAST-7922") is None
    assert v.family("aws-cloudfront") == "aws"


def test_owners_join_runs_and_counts(tmp_path, capsys):
    v = _load()
    h = _host("cf", ["104.18.0.10"], {"server": "cloudflare", "cf-ray": "x"})
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps([h]))
    owners = tmp_path / "owners.csv"
    owners.write_text("104.18.0.10,CLOUDFLARENET - Cloudflare, Inc.\n")
    rc = v.main([str(scan), "--owners", str(owners)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "agree with owner: 1/1" in out


def test_main_rejects_non_list(tmp_path):
    v = _load()
    bad = tmp_path / "x.json"
    bad.write_text('{"not": "a list"}')
    assert v.main([str(bad)]) == 2
