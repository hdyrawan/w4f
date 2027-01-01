#!/usr/bin/env python3
"""Check --verify against real web application firewalls, in throwaway containers.

    python3 scripts/waf_lab/lab.py run

starts WAFs, ordinary applications without one, and nginx rules that model refusals
--verify can't recognise. It scans each with this checkout's w4f, without and with
--verify, and compares the results with expectations.txt. It needs Docker and Python
3.10 on x86-64, nothing else. Setup, labels and cleanup are shared with the origin lab:
see scripts/labkit.

    lab.py down --state FILE   clean up after a run that was killed outright

Exit codes: 0 as expected, 1 a result differs, 2 the lab could not run.

Everything is pinned by digest or checksum. Left out for that reason: Coraza from
Caddy's download page, which compiles it on request. Left out for size: Jenkins, which
refuses an ordinary request too. An S3 server that does the same stands in for it.
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import sys
import tarfile
from typing import NamedTuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from labkit import (LIBRARY, NGINX_IMAGE, Lab, LabError, Server, fetch, guarded,  # noqa: E402
                    log, page, report)

CERT = ("-e", "SSL_CERT_FILE=/crt/leaf.pem", "-e", "SSL_CERT_KEY_FILE=/crt/leaf.key",
        "-e", "BACKEND=http://app:8080")
CRS = "ghcr.io/coreruleset/modsecurity-crs:4.32.0-"
PORT = 8443

# NAXSI is a binary module that loads only into the nginx it was built for, Alpine 3.18's
# own. That release gets no more updates. If its packages ever change all the same, the
# checksums stop the lab instead of letting the two drift apart.
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.18/main/x86_64/"
NAXSI_URL = ("https://github.com/wargio/naxsi/releases/download/1.8/"
             "alpine-3.18.2-nginx-mod-http-naxsi-1.24.0-r6.apk")
NAXSI_SHA256 = "bc81633c6bcfe8f981e173100d130f00286eaeb8927c9b1415d5eaf04603e7d0"
# package, checksum, the files wanted from it
NAXSI_PACKAGES = (
    (NAXSI_URL, NAXSI_SHA256, ("usr/lib/nginx/modules/ngx_http_naxsi_module.so",
                               "etc/nginx/naxsi/naxsi_core.rules")),
    (ALPINE + "nginx-1.24.0-r7.apk",
     "45f541a5c0e852a2e6502ccc8d696b8844d6ad446599add8aa4780685de892b1", ("usr/sbin/nginx",)),
    (ALPINE + "pcre-8.45-r3.apk",
     "840f71e30206224931fd6bd22f3fdce89f06ef2c2c8109197946a652843f9f9b",
     ("usr/lib/libpcre.so.1",)),
)
# Runs nginx through the loader, so that the mounted files need no execute permission.
NAXSI_START = ("mkdir -p /run/nginx /var/lib/nginx/tmp && exec /lib/ld-musl-x86_64.so.1 "
               "--library-path /naxsi /naxsi/nginx -e /dev/stderr -g 'daemon off;'")

# Served by "front", which adds TLS: applications, WAFs and models that have none.
FRONTED = ("coraza", "anubis", "adminer", "registry", "s3",
           "m-close", "m-stall", "m-page200", "m-redirect", "m-redirect-home")
# Where a site answers 200 if "/" does not.
READY_PATH = {"s3": "health", "m-redirect-home": "home"}
# Every site is NAME.shop.test on PORT.
SITES = ("plain", "crs-nginx", "crs-apache", "bunkerweb", "naxsi", *FRONTED)

# The application first: the others look it up when they start. "front" looks them up.
SERVERS = {
    "app": Server(NGINX_IMAGE, "app.conf", "/etc/nginx/nginx.conf", "app",
                  ("--network-alias", "plain.shop.test")),
    "crs-nginx": Server(CRS + "nginx-alpine-202612290212@sha256:"
                        "9b03c9dc266f944e2383c8ed7d941ad02493cdc931b254122925d54e0861c76d",
                        None, None, "crs-nginx.shop.test", CERT),
    "crs-apache": Server(CRS + "apache-alpine-202612290212@sha256:"
                         "b78b30bd39a4a81cc3f56ac17f0a93f80d6cce867e180955b89b6e23d5853aac",
                         None, None, "crs-apache.shop.test", CERT),
    "bunkerweb": Server("ghcr.io/bunkerity/bunkerweb:1.6.20@sha256:"
                        "c618d7ee1258aa444c547b7dd25602eda93ed744c6f549d59435db75f3f2f397",
                        "bunkerweb.sh", "/lab.sh", "bunkerweb.shop.test",
                        ("--entrypoint", "sh"), ("/lab.sh",)),
    "naxsi": Server(LIBRARY + "alpine:3.18.12@sha256:"
                    "de0eb0b3f2a47ba1eb89389859a9bd88b28e82f5826b6969ad604979713c2d4f",
                    "naxsi.conf", "/etc/nginx/nginx.conf", "naxsi.shop.test",
                    command=("sh", "-c", NAXSI_START)),
    "coraza": Server("ghcr.io/coreruleset/coraza-crs:4.32.0-caddy-alpine-202612230412@sha256:"
                     "991042dbdd456c449fc8308c480905bf0a5a10efd001de2d3f2524cd762ab463",
                     None, None, "coraza", ("-e", "BACKEND=app:8080")),
    "anubis": Server("ghcr.io/techarohq/anubis:v1.29.1@sha256:"
                     "077444e53e9b6b92ed8c6a71074b5327911109a6a8e1c87b57aa8ef03919f76d",
                     None, None, "anubis", ("-e", "TARGET=http://app:8080")),
    "adminer": Server(LIBRARY + "adminer:5.5.1-standalone@sha256:"
                      "966e045e8896fc7046946c954a049e1da58debca1ccef4ac664d55a1f30fd062",
                      None, None, "adminer"),
    "registry": Server(LIBRARY + "registry:3@sha256:"
                       "b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586",
                       None, None, "registry"),
    "s3": Server("ghcr.io/versity/versitygw:v1.12.0@sha256:"
                 "6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158",
                 None, None, "s3",
                 ("-e", "ROOT_ACCESS_KEY=lab", "-e", "ROOT_SECRET_KEY=throwaway"),
                 ("--port", ":7070", "--health", "/health", "posix", "/tmp")),
    "front": Server(NGINX_IMAGE, "front.conf", "/etc/nginx/nginx.conf", None,
                    tuple(x for n in FRONTED for x in ("--network-alias", f"{n}.shop.test"))),
}


class Case(NamedTuple):
    site: str
    verify: bool
    finding: str
    outcome: str
    exposure: str
    note: str


def parse_expectations(text: str) -> list[Case]:
    cases = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(None, 5)
        if len(fields) != 6 or fields[0] not in SITES or fields[1] not in ("passive", "verify"):
            raise LabError(f"expectations line {number}: cannot be read")
        cases.append(Case(fields[0], fields[1] == "verify", *fields[2:]))
    if {(c.site, c.verify) for c in cases} != {(s, v) for s in SITES for v in (True, False)} \
            or len(cases) != 2 * len(SITES):
        raise LabError("expectations: every site needs one passive and one verify line")
    return cases


def finding(result: dict) -> str:
    """What a w4f result says about a filter, in the form of expectations.txt."""
    def code(status) -> str:
        m = re.match(r"HTTP/\S+ (\d{3})", str(status))
        return m[1] if m else str(status)
    found = []
    block, unnamed = result.get("block"), result.get("request_filter")
    if block:
        found.append(f"block:{block.get('vendor')}:{code(block.get('status'))}")
    if unnamed:
        found.append(f"filter:{code(unnamed.get('ordinary'))}->{code(unnamed.get('probe'))}")
    return "+".join(found) or "none"


def outcome(result: dict) -> str:
    """The ``verify`` record as "outcome" or "outcome:why", or "-" without one."""
    seen = result.get("verify") or {}
    return ":".join(filter(None, (seen.get("outcome"), seen.get("why")))) or "-"


def compare(case: Case, result: dict, exit_code: int) -> tuple[bool, str]:
    exposure = (result.get("exposure") or {}).get("exposure")
    got = (finding(result), outcome(result), exposure, exit_code)
    want = (case.finding, case.outcome,
            exposure if exposure in case.exposure.split("|") else case.exposure, 0)
    line = (f"{'verify ' if case.verify else 'passive'} {got[0]:<20} {got[1]:<30} "
            f"{got[2]:<16} {case.note}")
    if got != want:
        line += f"\n      wanted {case.finding} {case.outcome} {case.exposure}, exit {want[3]}; exit was {exit_code}"
        line += f"\n      error: {result['error']}" if result.get("error") else ""
    return got == want, line


def check(lab: Lab, cases: list[Case]):
    for site in SITES:
        lines = []
        for case in (c for c in cases if c.site == site):
            p = lab.in_runner("python", "-m", "w4f", "--target", f"{site}.shop.test:{PORT}",
                              "--timeout", "4", "--quiet", "--json", "/dev/stdout",
                              *(("--verify",) if case.verify else ()), check=False)
            try:
                lines.append(compare(case, json.loads(p.stdout)[0], p.returncode))
            except (ValueError, LookupError):
                lines.append((False, f"no usable output from w4f (exit {p.returncode})\n"
                                     f"{p.stderr.strip()}"))
        yield f"[{site}]", lines


def naxsi_files() -> dict[str, bytes]:
    """nginx, NAXSI, its rules and PCRE, out of Alpine packages (gzipped tar files)."""
    files = {}
    for url, sha256, wanted in NAXSI_PACKAGES:
        with tarfile.open(fileobj=io.BytesIO(fetch(url, sha256)), mode="r:gz",
                          ignore_zeros=True) as tar:
            for name in wanted:
                files["naxsi/" + name.rpartition("/")[2]] = tar.extractfile(name).read()
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Container lab for w4f --verify.")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="start everything, compare, and clean up")
    sub.add_parser("down", help="clean up after a run that was killed").add_argument(
        "--state", required=True, type=pathlib.Path)
    args = ap.parse_args(argv)

    def work(session) -> int:
        if args.command == "down":
            Lab(args.state).load().stop()
            return 0
        cases = parse_expectations((HERE / "expectations.txt").read_text())
        lab = session.temporary("lab.py", here=HERE, servers=SERVERS)
        # the S3 server refuses /, which is the point of it, so ask for its health page
        lab.start({s: [PORT] for s in ("app", "crs-nginx", "crs-apache", "bunkerweb", "naxsi",
                                       "front")},
                  [f"https://{s}.shop.test:{PORT}/{READY_PATH.get(s, '')}" for s in SITES],
                  {"www/index.html": page("shop"), **naxsi_files()}, log)
        good = report(check(lab, cases))
        print("WAF lab: " + ("all as expected" if good else "results differ"))
        return 0 if good else 1
    return guarded("WAF lab", work)


if __name__ == "__main__":
    sys.exit(main())
