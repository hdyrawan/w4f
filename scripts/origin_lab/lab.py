#!/usr/bin/env python3
"""Check --check-origin against real web servers, in throwaway containers.

    python3 scripts/origin_lab/lab.py run

starts nginx, Apache, Caddy and HAProxy with origins that are open or closed in
different ways, runs this checkout's w4f against them, and compares the results
with expectations.txt. It needs Docker and Python 3.10, nothing else. The servers
sit on a Docker network with no way out and publish no ports.

For a job that wants the servers without the comparison (Linux only, since the
host has to reach the containers directly):

    lab.py up --state FILE              start the servers, record them in FILE
    lab.py address --state FILE         print the edge's address
    lab.py origins --state FILE GROUP   print a --known-origins file for a group
    lab.py down --state FILE            remove exactly what that `up` created

Everything created carries a label unique to the run, and only objects with that
label are ever removed. Pulled images stay.

Exit codes: 0 as expected, 1 a result differs, 2 the lab could not run.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import NamedTuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from labkit import (LIBRARY, NGINX_IMAGE, RUNNER_IMAGE, Lab, LabError, Server,  # noqa: E402,F401
                    guarded, log, page, report)

SITE = "www.shop.test"

# In start order: the edge looks its origin up when it starts.
SERVERS = {
    "nginx": Server(NGINX_IMAGE, "nginx.conf", "/etc/nginx/nginx.conf", "origin-nginx"),
    "httpd": Server(LIBRARY + "httpd:2.4.72@sha256:"
                    "1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc",
                    "httpd.conf", "/usr/local/apache2/conf/httpd.conf"),
    "caddy": Server(LIBRARY + "caddy:2.11.9@sha256:"
                    "ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7",
                    "Caddyfile", "/etc/caddy/Caddyfile"),
    "haproxy": Server(LIBRARY + "haproxy:3.4.11@sha256:"
                      "6dc3d03965d4288ff2633b36459c9f2cc45cf4cebe6bced46cf21d9ea02311ba",
                      "haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg"),
    "edge": Server(NGINX_IMAGE, "edge.conf", "/etc/nginx/nginx.conf", SITE),
}


# --- expectations and comparison (no Docker; see tests/test_origin_lab.py) ----

class Case(NamedTuple):
    server: str
    port: int
    accepted: tuple[tuple[str, str | None], ...]     # (state, refusal basis)
    note: str


class Group(NamedTuple):
    gates: dict[str, int]
    cases: list[Case]


def parse_expectations(text: str) -> dict[str, Group]:
    groups: dict[str, Group] = {}
    group = None
    seen = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("["):
                name, _, gates = line[1:].partition("]")
                if name in groups:
                    raise ValueError("repeated group")
                group = groups[name] = Group(
                    {g: int(code) for g, code in (x.split("=") for x in gates.split())}, [])
                continue
            server, port, states, note = line.split(None, 3)
            if group is None or server not in SERVERS or (server, int(port)) in seen:
                raise ValueError("no group, unknown server, or repeated port")
            seen.add((server, int(port)))
            accepted = tuple((state, basis or None) for state, _, basis in
                             (s.partition(":") for s in states.split("|")))
            group.cases.append(Case(server, int(port), accepted, note))
        except ValueError as e:
            raise LabError(f"expectations line {number}: {e}") from None
    if not groups or not all(g.gates and g.cases for g in groups.values()):
        raise LabError("expectations: every group needs a gate and a case")
    return groups


def compare(cases: list[Case], checks: list[dict],
            addresses: dict[str, str]) -> list[tuple[bool, str]]:
    """(ok, line) for every case, and for every result nobody expected."""
    left = list(checks)
    lines = []
    for case in cases:
        where = (addresses[case.server], case.port)
        mine = [c for c in left if (c.get("address"), c.get("port")) == where]
        left = [c for c in left if c not in mine]
        found = [(c.get("state"), c.get("refusal_basis")) for c in mine]
        ok = len(found) == 1 and found[0] in case.accepted
        got = ", ".join(_outcome(f) for f in found) or "no result"
        line = f"{case.server:<7} {case.port} {got:<27} {case.note}"
        if not ok:
            line += "\n      wanted " + " or ".join(_outcome(a) for a in case.accepted)
            line += "".join(f"\n      reason: {c.get('reason')}" for c in mine)
        lines.append((ok, line))
    for c in left:
        lines.append((False, f"unexpected result: {c.get('address')}:{c.get('port')} "
                             f"{c.get('state')} ({c.get('reason')})"))
    return lines


def _outcome(pair: tuple[str | None, str | None]) -> str:
    return f"{pair[0]}:{pair[1]}" if pair[1] else str(pair[0])


def origins(lab: Lab, group: Group) -> str:
    return "".join(f"{SITE} {lab.state['addresses'][c.server]}:{c.port}\n" for c in group.cases)


def start(lab: Lab, groups: dict[str, Group]) -> None:
    ports: dict[str, list[int]] = {"edge": [443]}
    for c in (c for g in groups.values() for c in g.cases):
        if ("unreachable", None) not in c.accepted:
            ports.setdefault(c.server, []).append(c.port)
    lab.start(ports, [f"https://{SITE}/"],
              {"www/index.html": page("shop"), "other/index.html": page("garden")}, log)


def check(lab: Lab, groups: dict[str, Group]):
    """Run w4f once for each gate of each group. Yields groups for report()."""
    for name, group in groups.items():
        for gate, want in group.gates.items():
            title = f"[{name}] --fail-on {gate}"
            p = lab.in_runner("python", "-m", "w4f", "--target", SITE, "--check-origin",
                              "--known-origins", "/dev/stdin", "--fail-on", gate,
                              "--quiet", "--json", "/dev/stdout",
                              check=False, stdin=origins(lab, group), timeout=300)
            try:
                checks = json.loads(p.stdout)[0]["exposure"]["origin_checks"]
            except (ValueError, LookupError):
                yield title, [(False, f"no usable output from w4f (exit {p.returncode})\n"
                                      f"{p.stderr.strip()}")]
                continue
            lines = compare(group.cases, checks, lab.state["addresses"])
            lines.append((p.returncode == want,
                          f"exit code {p.returncode} with --fail-on {gate}"
                          + ("" if p.returncode == want else f", wanted {want}")))
            yield title, lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Container lab for w4f --check-origin.")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="start everything, compare, and clean up")
    for name, text in (("up", "start the servers and leave them running"),
                       ("down", "remove what `up` created"),
                       ("address", "print the edge's address"),
                       ("origins", "print a --known-origins file for one group")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--state", required=True, type=pathlib.Path)
        if name == "origins":
            p.add_argument("group")
    args = ap.parse_args(argv)

    def work(session) -> int:
        groups = parse_expectations((HERE / "expectations.txt").read_text())
        if args.command in ("down", "address", "origins"):
            existing = Lab(args.state).load()
            if args.command == "down":
                existing.stop()
            elif not existing.state.get("addresses"):
                raise LabError("that lab never became ready")
            elif args.command == "address":
                print(existing.state["addresses"]["edge"])
            elif args.group not in groups:
                raise LabError(f"no group {args.group!r}; there is {', '.join(groups)}")
            else:
                print(origins(existing, groups[args.group]), end="")
            return 0
        if args.command == "up":
            session.lab = lab = Lab(args.state, HERE, SERVERS)
            start(lab, groups)
            lab.drop_runner()
            session.keep = True
            log(f"ready; remove with: lab.py down --state {args.state}")
            return 0
        lab = session.temporary("lab.py", here=HERE, servers=SERVERS)
        start(lab, groups)
        good = report(check(lab, groups))
        print("origin lab: " + ("all as expected" if good else "results differ"))
        return 0 if good else 1
    return guarded("origin lab", work)


if __name__ == "__main__":
    sys.exit(main())
