#!/usr/bin/env python3
"""Check --verify against real web application firewalls, in throwaway containers.

    python3 scripts/waf_lab/lab.py run

starts OWASP CRS on nginx and on Apache, BunkerWeb, and a server without a WAF, scans
each with this checkout's w4f, without and with --verify, and compares the results
with expectations.txt. It needs Docker and Python 3.10, nothing else. Setup, labels and
cleanup are shared with the origin lab: see scripts/labkit.

    lab.py down --state FILE   clean up after a run that was killed outright

Exit codes: 0 as expected, 1 a result differs, 2 the lab could not run.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import NamedTuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from labkit import NGINX_IMAGE, Lab, LabError, Server, guarded, log, page, report  # noqa: E402

CERT = ("-e", "SSL_CERT_FILE=/crt/leaf.pem", "-e", "SSL_CERT_KEY_FILE=/crt/leaf.key",
        "-e", "BACKEND=http://app:8080")
CRS = "owasp/modsecurity-crs:4.32.0-"

# The application first: the others look it up when they start.
SERVERS = {
    "plain": Server(NGINX_IMAGE, "app.conf", "/etc/nginx/nginx.conf", "app",
                    ("--network-alias", "plain.shop.test")),
    "crs-nginx": Server(CRS + "nginx-alpine-202612290212@sha256:"
                        "9b03c9dc266f944e2383c8ed7d941ad02493cdc931b254122925d54e0861c76d",
                        None, None, "crs-nginx.shop.test", CERT),
    "crs-apache": Server(CRS + "apache-alpine-202612290212@sha256:"
                         "b78b30bd39a4a81cc3f56ac17f0a93f80d6cce867e180955b89b6e23d5853aac",
                         None, None, "crs-apache.shop.test", CERT),
    "bunkerweb": Server("bunkerity/bunkerweb:1.6.20@sha256:"
                        "c618d7ee1258aa444c547b7dd25602eda93ed744c6f549d59435db75f3f2f397",
                        "bunkerweb.sh", "/lab.sh", "bunkerweb.shop.test",
                        ("--entrypoint", "sh"), ("/lab.sh",)),
}
PORT = 8443


class Case(NamedTuple):
    server: str
    verify: bool
    finding: str
    exposure: str
    note: str


def parse_expectations(text: str) -> list[Case]:
    cases = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(None, 4)
        if len(fields) != 5 or fields[0] not in SERVERS or fields[1] not in ("passive", "verify"):
            raise LabError(f"expectations line {number}: cannot be read")
        cases.append(Case(fields[0], fields[1] == "verify", *fields[2:]))
    if {(c.server, c.verify) for c in cases} != {(s, v) for s in SERVERS for v in (True, False)} \
            or len(cases) != 2 * len(SERVERS):
        raise LabError("expectations: every server needs one passive and one verify line")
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


def compare(case: Case, result: dict, exit_code: int) -> tuple[bool, str]:
    got = (finding(result), (result.get("exposure") or {}).get("exposure"), exit_code)
    want = (case.finding, case.exposure, 0)
    line = f"{'verify ' if case.verify else 'passive'} {got[0]:<20} {got[1]:<16} {case.note}"
    if got != want:
        line += f"\n      wanted {want[0]} {want[1]}, exit {want[2]}; exit was {exit_code}"
        line += f"\n      error: {result['error']}" if result.get("error") else ""
    return got == want, line


def check(lab: Lab, cases: list[Case]):
    for server in SERVERS:
        lines = []
        for case in (c for c in cases if c.server == server):
            p = lab.in_runner("python", "-m", "w4f", "--target", f"{server}.shop.test:{PORT}",
                              "--quiet", "--json", "/dev/stdout",
                              *(("--verify",) if case.verify else ()), check=False)
            try:
                lines.append(compare(case, json.loads(p.stdout)[0], p.returncode))
            except (ValueError, LookupError):
                lines.append((False, f"no usable output from w4f (exit {p.returncode})\n"
                                     f"{p.stderr.strip()}"))
        yield f"[{server}]", lines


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
        lab.start({s: [PORT] for s in SERVERS},
                  [f"https://{s}.shop.test:{PORT}/" for s in SERVERS],
                  {"www/index.html": page("shop")}, log)
        good = report(check(lab, cases))
        print("WAF lab: " + ("all as expected" if good else "results differ"))
        return 0 if good else 1
    return guarded("WAF lab", work)


if __name__ == "__main__":
    sys.exit(main())
