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
import contextlib
import json
import pathlib
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SITE = "www.shop.test"
LABEL = "w4f.origin-lab.run"
WORKDIR_PREFIX = "w4f-origin-lab-"
READY_SECONDS = 60

RUNNER_IMAGE = ("python:3.12.16-slim@sha256:"
                "df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76")
NGINX_IMAGE = ("nginx:1.30.9-alpine@sha256:"
               "83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce")


class Server(NamedTuple):
    image: str
    config: str                 # file in servers/
    target: str                 # where the image expects it
    alias: str | None = None    # extra name on the lab network


# In start order: the edge looks its origin up when it starts.
SERVERS = {
    "nginx": Server(NGINX_IMAGE, "nginx.conf", "/etc/nginx/nginx.conf", "origin-nginx"),
    "httpd": Server("httpd:2.4.72@sha256:"
                    "1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc",
                    "httpd.conf", "/usr/local/apache2/conf/httpd.conf"),
    "caddy": Server("caddy:2.11.9@sha256:"
                    "ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7",
                    "Caddyfile", "/etc/caddy/Caddyfile"),
    "haproxy": Server("haproxy:3.4.11@sha256:"
                      "6dc3d03965d4288ff2633b36459c9f2cc45cf4cebe6bced46cf21d9ea02311ba",
                      "haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg"),
    "edge": Server(NGINX_IMAGE, "edge.conf", "/etc/nginx/nginx.conf", SITE),
}


class LabError(Exception):
    """The lab itself failed, which says nothing about w4f."""


class Interrupted(BaseException):
    def __init__(self, signum: int):
        self.signum = signum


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


# --- signals and Docker -------------------------------------------------------

_shielded = False
_pending: int | None = None


def _on_signal(signum, _frame) -> None:
    global _pending
    if _shielded:
        _pending = signum
        return
    raise Interrupted(signum)


@contextlib.contextmanager
def shield():
    """Hold signals back while something is created.

    Killing the docker client half-way does not stop the daemon, so an object
    could appear after the cleanup that should have removed it."""
    global _shielded
    was, _shielded = _shielded, True
    try:
        yield
    finally:
        _shielded = was
    if _pending and not _shielded:
        raise Interrupted(_pending)


def docker(*args: str, check: bool = True, stdin: str | None = None,
           timeout: float = 120) -> subprocess.CompletedProcess:
    try:
        # Its own session, so that Ctrl-C reaches this script alone.
        p = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                           timeout=timeout, start_new_session=True)
    except FileNotFoundError:
        raise LabError("docker is not installed") from None
    except subprocess.TimeoutExpired:
        raise LabError(f"docker {args[0]} took longer than {timeout:.0f}s") from None
    if check and p.returncode:
        raise LabError(f"docker {' '.join(args[:2])} failed: {p.stderr.strip()[-2000:]}")
    return p


# --- the lab ------------------------------------------------------------------

def _pages() -> dict[str, str]:
    """Two sites of plain text, over 1 KB each and with no text in common."""
    def page(word: str) -> str:
        text = "\n".join(f"<p>{word} {i}: {word}{i * 7} {word}{i * 11} {word}{i * 13} "
                         f"{word}{i * 17}</p>" for i in range(1, 80))
        return (f"<!doctype html><html><head><title>{word}</title></head><body>\n{text}\n"
                "</body></html>\n")
    return {"www/index.html": page("shop"), "other/index.html": page("garden")}


class Lab:
    def __init__(self, state_file: pathlib.Path):
        self.state_file = state_file
        self.state: dict = {}

    # state is saved before the thing it describes exists, so `down` can find the
    # remains of an `up` that was killed outright
    def _save(self, **changes) -> None:
        self.state.update(changes)
        tmp = self.state_file.with_name(self.state_file.name + ".tmp")
        tmp.write_text(json.dumps(self.state, indent=2))
        tmp.replace(self.state_file)

    def load(self) -> "Lab":
        try:
            self.state = json.loads(self.state_file.read_text())
            if not re.fullmatch(r"[0-9a-f]{12}", self.state["run"]):
                raise ValueError("bad run id")
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise LabError(f"cannot use state file {self.state_file}: {e}") from None
        return self

    @property
    def label(self) -> str:
        return f"{LABEL}={self.state['run']}"

    def _start(self, name: str, image: str, *options: str, command=()) -> None:
        with shield():
            p = docker("run", "-d", "--pull=never", "--name",
                       f"w4f-lab-{self.state['run']}-{name}", "--label", self.label,
                       *options, image, *command)
            self._save(containers={**self.state["containers"], name: p.stdout.strip()})

    def in_runner(self, *command: str, **kw) -> subprocess.CompletedProcess:
        return docker("exec", "-i", "-e", "PYTHONPATH=/src",
                      self.state["containers"]["runner"], *command, **kw)

    def start(self, cases: list[Case], log) -> None:
        run = secrets.token_hex(6)
        with shield():
            try:                    # exclusive, so two starts can never share one file
                self.state_file.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                raise LabError(f"{self.state_file} exists: run `down` first") from None
            work = pathlib.Path(tempfile.mkdtemp(prefix=WORKDIR_PREFIX))
            self._save(run=run, workdir=str(work), network=None, containers={}, addresses={})

        for image in dict.fromkeys([RUNNER_IMAGE, *(s.image for s in SERVERS.values())]):
            if docker("image", "inspect", image, check=False).returncode:
                log(f"pulling {image.split('@')[0]}")
                docker("pull", "-q", image, timeout=600)

        log("preparing certificates")
        # On the default bridge first, because pip needs the package index.
        self._start("runner", RUNNER_IMAGE, "--init",
                    "-e", "PYTHONDONTWRITEBYTECODE=1",
                    "-v", f"{ROOT / 'w4f'}:/src/w4f:ro", "-v", f"{HERE}:/lab:ro",
                    command=("sleep", "infinity"))
        self.in_runner("pip", "install", "-q", "--root-user-action=ignore",
                       "--disable-pip-version-check", "--no-deps", "--only-binary=:all:",
                       "--require-hashes", "-r", "/lab/requirements.txt", timeout=300)
        files = json.loads(self.in_runner("python", "/lab/in_runner.py", "certs").stdout)
        files = {**{f"crt/{n}": text for n, text in files.items()}, **_pages()}
        for name, text in files.items():
            path = work / name
            path.parent.mkdir(mode=0o755, exist_ok=True)
            path.write_text(text)
            # Servers drop root before reading. The parent directory is 0700, so
            # other users of this machine still cannot get here.
            path.parent.chmod(0o755)
            path.chmod(0o644)

        log("starting servers")
        network = f"w4f-lab-{run}"
        with shield():
            p = docker("network", "create", "--internal", "--label", self.label, network)
            self._save(network=p.stdout.strip())
        docker("network", "connect", network, self.state["containers"]["runner"])
        docker("network", "disconnect", "bridge", self.state["containers"]["runner"])
        for name, s in SERVERS.items():
            self._start(name, s.image, "--network", network,
                        *(("--network-alias", s.alias) if s.alias else ()),
                        "-v", f"{HERE / 'servers' / s.config}:{s.target}:ro",
                        "-v", f"{work / 'crt'}:/crt:ro", "-v", f"{work / 'www'}:/www:ro",
                        "-v", f"{work / 'other'}:/other:ro")
        self._wait(cases, network)

    def _inspect(self, name: str) -> dict:
        return json.loads(docker("inspect", self.state["containers"][name]).stdout)[0]

    def _wait(self, cases: list[Case], network: str) -> None:
        deadline = time.monotonic() + READY_SECONDS
        ports: dict[str, list[int]] = {"edge": [443]}
        for c in cases:
            if ("unreachable", None) not in c.accepted:
                ports.setdefault(c.server, []).append(c.port)
        missing = ["not checked yet"]
        while time.monotonic() < deadline:
            info = {name: self._inspect(name) for name in SERVERS}
            dead = [n for n, i in info.items() if not i["State"]["Running"]]
            if dead:
                raise LabError(f"server did not stay up: {', '.join(dead)}\n{self._logs(dead)}")
            addresses = {n: i["NetworkSettings"]["Networks"][network]["IPAddress"]
                         for n, i in info.items()}
            argv = [x for n, p in ports.items() for x in (addresses[n], ",".join(map(str, p)))]
            missing = json.loads(self.in_runner("python", "/lab/in_runner.py", "pending",
                                                *argv).stdout)
            if not missing:
                self._save(addresses=addresses)
                return
            time.sleep(0.5)
        raise LabError(f"not ready after {READY_SECONDS}s: {'; '.join(missing)}\n"
                       + self._logs(SERVERS))

    def _logs(self, names) -> str:
        out = []
        for n in names:
            p = docker("logs", "--tail", "40", self.state["containers"][n], check=False)
            out.append(f"--- {n}\n{(p.stdout + p.stderr).strip()}")
        return "\n".join(out)

    def drop_runner(self) -> None:
        with shield():
            docker("rm", "-f", "-v", self.state["containers"]["runner"])
            self._save(containers={n: i for n, i in self.state["containers"].items()
                                   if n != "runner"})

    def origins(self, group: Group) -> str:
        return "".join(f"{SITE} {self.state['addresses'][c.server]}:{c.port}\n"
                       for c in group.cases)

    def stop(self) -> None:
        """Remove this run's objects: what was recorded, and anything else that
        carries its label. An object without that label is left alone."""
        problems = []
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)        # a second Ctrl-C must not stop this
        for kind, recorded, find, remove in (
                ("container", list(self.state.get("containers", {}).values()),
                 ("ps", "-aq", "--no-trunc"), ("rm", "-f", "-v")),
                ("network", [self.state.get("network")],
                 ("network", "ls", "-q", "--no-trunc"), ("network", "rm"))):
            try:
                labelled = docker(*find, "--filter", f"label={self.label}").stdout.split()
                for i in labelled:
                    p = docker(*remove, i, check=False)
                    if p.returncode:
                        problems.append(f"{kind} {i[:12]}: {p.stderr.strip()}")
                for i in recorded:
                    if i and i not in labelled and docker(
                            kind, "inspect", i, check=False).returncode == 0:
                        problems.append(f"{kind} {i[:12]} is recorded but does not carry "
                                        f"the label {self.label}; left alone")
            except LabError as e:
                problems.append(str(e))
        work = pathlib.Path(self.state.get("workdir", ""))
        if problems:
            raise LabError("cleanup incomplete, state kept in "
                           f"{self.state_file}:\n" + "\n".join(problems))
        self.state_file.unlink(missing_ok=True)
        if work.name.startswith(WORKDIR_PREFIX) and work.is_dir() and not work.is_symlink():
            shutil.rmtree(work)


def check(lab: Lab, groups: dict[str, Group]) -> bool:
    """Run w4f once for each gate of each group. True when all is as expected."""
    good = True
    for name, group in groups.items():
        for gate, want in group.gates.items():
            p = lab.in_runner("python", "-m", "w4f", "--target", SITE, "--check-origin",
                              "--known-origins", "/dev/stdin", "--fail-on", gate,
                              "--quiet", "--json", "/dev/stdout",
                              check=False, stdin=lab.origins(group), timeout=300)
            try:
                checks = json.loads(p.stdout)[0]["exposure"]["origin_checks"]
            except (ValueError, LookupError):
                print(f"FAIL  [{name}] no usable output from w4f (exit {p.returncode})\n"
                      f"{p.stderr.strip()}")
                good = False
                continue
            lines = compare(group.cases, checks, lab.state["addresses"])
            lines.append((p.returncode == want,
                          f"exit code {p.returncode} with --fail-on {gate}"
                          + ("" if p.returncode == want else f", wanted {want}")))
            print(f"[{name}] --fail-on {gate}")
            for ok, line in lines:
                print("  ok  " if ok else "  FAIL", line)
                good = good and ok
    return good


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
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, _on_signal)

    sys.stdout.reconfigure(line_buffering=True)     # keep both streams in order in CI

    def log(text: str) -> None:
        print(text, file=sys.stderr, flush=True)

    lab = None
    keep = code = 0
    try:
        groups = parse_expectations((HERE / "expectations.txt").read_text())
        cases = [c for g in groups.values() for c in g.cases]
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
                print(existing.origins(groups[args.group]), end="")
            return 0
        if args.command == "up":
            if args.state.exists():
                raise LabError(f"{args.state} exists: run `down` first")
            state_file = args.state
        else:
            state_file = pathlib.Path(tempfile.gettempdir(),
                                      f"{WORKDIR_PREFIX}{secrets.token_hex(6)}.json")
            log(f"if this is killed outright: lab.py down --state {state_file}")
        lab = Lab(state_file)
        lab.start(cases, log)
        if args.command == "up":
            lab.drop_runner()
            keep = 1
            log(f"ready; remove with: lab.py down --state {state_file}")
        else:
            code = 0 if check(lab, groups) else 1
            print("origin lab: " + ("all as expected" if code == 0 else "results differ"))
    except LabError as e:
        log(f"origin lab error: {e}")
        code = 2
    except Interrupted as e:
        log(f"interrupted by {signal.Signals(e.signum).name}, cleaning up")
        code, keep = 128 + e.signum, 0
    finally:
        if lab and lab.state and not keep:
            try:
                lab.stop()
            except LabError as e:
                log(f"origin lab error: {e}")
                code = code or 2
    return code


if __name__ == "__main__":
    sys.exit(main())
