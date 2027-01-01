"""What the container labs share: starting servers, waiting for them, running this
checkout's w4f next to them, and removing everything again.

Everything created carries a label unique to the run, and only objects with that
label are ever removed. Pulled images stay. The servers sit on a Docker network with
no way out and publish no ports.

See scripts/origin_lab and scripts/waf_lab.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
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
import urllib.request
from typing import NamedTuple
from urllib.parse import urlsplit

KIT = pathlib.Path(__file__).resolve().parent
ROOT = KIT.parent.parent
LABEL = "w4f.lab.run"
WORKDIR_PREFIX = "w4f-lab-"
READY_SECONDS = 60

# Not from Docker Hub, which limits anonymous pulls. Same digests as there.
LIBRARY = "public.ecr.aws/docker/library/"
RUNNER_IMAGE = (LIBRARY + "python:3.12.16-slim@sha256:"
                "df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76")
NGINX_IMAGE = (LIBRARY + "nginx:1.30.9-alpine@sha256:"
               "83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce")


class Server(NamedTuple):
    image: str
    config: str | None                  # file in the lab's servers/
    target: str | None                  # where the image expects it
    alias: str | None = None            # extra name on the lab network
    options: tuple[str, ...] = ()       # more `docker run` options
    command: tuple[str, ...] = ()       # instead of the image's own


class LabError(Exception):
    """The lab itself failed, which says nothing about w4f."""


class Interrupted(BaseException):
    def __init__(self, signum: int):
        self.signum = signum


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


def pull(image: str, work: pathlib.Path) -> None:
    """Pull a public image. An expired login for its registry makes that fail where an
    anonymous pull works, so the second attempt uses no stored login."""
    if docker("pull", "-q", image, check=False, timeout=600).returncode == 0:
        return
    host = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").stdout.strip()
    empty = work / "no-logins"
    empty.mkdir(exist_ok=True)
    docker("--config", str(empty), "--host", host, "pull", "-q", image, timeout=600)


def fetch(url: str, sha256: str) -> bytes:
    """Download a release file and refuse it unless the checksum is right."""
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
    except (OSError, http.client.HTTPException) as e:       # the latter when cut short
        raise LabError(f"cannot download {url}: {e}") from None
    found = hashlib.sha256(data).hexdigest()
    if found != sha256:
        raise LabError(f"{url} has checksum {found}, not {sha256}")
    return data


# --- the lab ------------------------------------------------------------------

def page(word: str) -> str:
    """A page of plain text, over 1 KB and sharing no text with another word's."""
    text = "\n".join(f"<p>{word} {i}: {word}{i * 7} {word}{i * 11} {word}{i * 13} "
                     f"{word}{i * 17}</p>" for i in range(1, 80))
    return (f"<!doctype html><html><head><title>{word}</title></head><body>\n{text}\n"
            "</body></html>\n")


class Lab:
    """Some servers and a runner for w4f, on a network with no way out."""

    def __init__(self, state_file: pathlib.Path, here: pathlib.Path | None = None,
                 servers: dict[str, Server] | None = None):
        """``here`` is the lab's directory, with its configuration in servers/."""
        self.state_file = state_file
        self.state: dict = {}
        self.here, self.servers = here, servers or {}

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

    def start(self, ports: dict[str, list[int]], sites: list[str],
              files: dict[str, str | bytes], log) -> None:
        """Start everything and wait until it answers.

        ``ports`` are the ports that must accept connections, by server. ``sites``
        are https URLs that must answer 200; their certificate covers each name.
        ``files`` are mounted in every server, as /<top directory>."""
        run = secrets.token_hex(6)
        with shield():
            try:                    # exclusive, so two starts can never share one file
                self.state_file.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                raise LabError(f"{self.state_file} exists: run `down` first") from None
            work = pathlib.Path(tempfile.mkdtemp(prefix=WORKDIR_PREFIX))
            self._save(run=run, workdir=str(work), network=None, containers={}, addresses={})

        for image in dict.fromkeys([RUNNER_IMAGE, *(s.image for s in self.servers.values())]):
            if docker("image", "inspect", image, check=False).returncode:
                log(f"pulling {image.split('@')[0]}")
                pull(image, work)

        log("preparing certificates")
        # On the default bridge first, because pip needs the package index.
        self._start("runner", RUNNER_IMAGE, "--init",
                    "-e", "PYTHONDONTWRITEBYTECODE=1",
                    "-v", f"{ROOT / 'w4f'}:/src/w4f:ro", "-v", f"{KIT}:/lab:ro",
                    command=("sleep", "infinity"))
        self.in_runner("pip", "install", "-q", "--root-user-action=ignore",
                       "--disable-pip-version-check", "--no-deps", "--only-binary=:all:",
                       "--require-hashes", "-r", "/lab/requirements.txt", timeout=300)
        certs = json.loads(self.in_runner("python", "/lab/in_runner.py", "certs",
                                          *dict.fromkeys(urlsplit(s).hostname for s in sites)
                                          ).stdout)
        files = {**{f"crt/{n}": text for n, text in certs.items()}, **files}
        for name, content in files.items():
            path = work / name
            path.parent.mkdir(mode=0o755, exist_ok=True)
            path.write_bytes(content.encode() if isinstance(content, str) else content)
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
        for name, s in self.servers.items():
            self._start(name, s.image, "--network", network,
                        *(("--network-alias", s.alias) if s.alias else ()),
                        *(("-v", f"{self.here / 'servers' / s.config}:{s.target}:ro")
                          if s.config else ()),
                        *(x for d in dict.fromkeys(n.split("/")[0] for n in files)
                          for x in ("-v", f"{work / d}:/{d}:ro")),
                        *s.options, command=s.command)
        self._wait(ports, sites, network)

    def _inspect(self, name: str) -> dict:
        return json.loads(docker("inspect", self.state["containers"][name]).stdout)[0]

    def _wait(self, ports: dict[str, list[int]], sites: list[str], network: str) -> None:
        deadline = time.monotonic() + READY_SECONDS
        missing = ["not checked yet"]
        while time.monotonic() < deadline:
            info = {name: self._inspect(name) for name in self.servers}
            dead = [n for n, i in info.items() if not i["State"]["Running"]]
            if dead:
                raise LabError(f"server did not stay up: {', '.join(dead)}\n{self._logs(dead)}")
            addresses = {n: i["NetworkSettings"]["Networks"][network]["IPAddress"]
                         for n, i in info.items()}
            argv = [x for n, p in ports.items() for x in (addresses[n], ",".join(map(str, p)))]
            missing = json.loads(self.in_runner("python", "/lab/in_runner.py", "pending",
                                                " ".join(sites), *argv).stdout)
            if not missing:
                self._save(addresses=addresses)
                return
            time.sleep(0.5)
        raise LabError(f"not ready after {READY_SECONDS}s: {'; '.join(missing)}\n"
                       + self._logs(self.servers))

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


# --- running one --------------------------------------------------------------

def log(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


class Session:
    """What ``guarded`` has to clean up. Set ``keep`` to leave the lab running."""
    lab: Lab | None = None
    keep = False

    def temporary(self, script: str, **kw) -> Lab:
        """A lab for one run, with a state file in case this process is killed."""
        state = pathlib.Path(tempfile.gettempdir(), f"{WORKDIR_PREFIX}{secrets.token_hex(6)}.json")
        log(f"if this is killed outright: {script} down --state {state}")
        self.lab = Lab(state, **kw)
        return self.lab


def guarded(name: str, work) -> int:
    """Run ``work(session)`` and return the exit code: its own, 2 when the lab failed,
    128 + N after signal N. Cleans up in every case."""
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, _on_signal)
    sys.stdout.reconfigure(line_buffering=True)     # keep both streams in order in CI
    session = Session()
    code = 0
    try:
        code = work(session)
    except LabError as e:
        log(f"{name} error: {e}")
        code = 2
    except Interrupted as e:
        log(f"interrupted by {signal.Signals(e.signum).name}, cleaning up")
        code, session.keep = 128 + e.signum, False
    finally:
        if session.lab and session.lab.state and not session.keep:
            try:
                session.lab.stop()
            except LabError as e:
                log(f"{name} error: {e}")
                code = code or 2
    return code


def report(groups) -> bool:
    """Print (title, [(ok, line), ...]) groups. True when every line is ok."""
    good = True
    for title, lines in groups:
        print(title)
        for ok, line in lines:
            print("  ok  " if ok else "  FAIL", line)
            good = good and ok
    return good
