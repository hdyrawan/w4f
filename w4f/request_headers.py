"""Extra request headers that identify an authorised tester (``--header``).

Reading and validating them, the lines they add to a request, which hosts may
receive them, and recognising their values in text that a server sent back. No
I/O apart from reading ``@FILE``.

A value may be a secret. So no message here quotes one, nor the input it came
from, and ``repr()`` shows names only.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import ipaddress
import json
import re
from collections.abc import Mapping
from urllib.parse import quote

from w4f.exposure import _SHARED_SUFFIX, _SLD_MARKERS

REDACTED = "[redacted]"
MIN_REDACTABLE = 3              # shorter values are all over ordinary text
MAX_VALUE = 1024
MAX_HEADERS = 16
_MAX_FILE = 65536

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")

# Not exhaustive: it stops the well-known headers that would change the request's
# framing, the answer being measured, or who the request claims to come from.
_FORBIDDEN = {why: names.split() for why, names in {
    "w4f or the connection controls it": """
        host connection keep-alive proxy-connection content-length transfer-encoding te
        trailer upgrade expect http2-settings proxy-authorization proxy-authenticate
        content-type content-encoding accept sec-websocket-* grpc-*""",
    "it changes the response being measured": """
        accept-* range if-* cache-control pragma fastly-debug x-http-method-override
        x-http-method x-method-override x-original-method x-original-url x-rewrite-url
        x-override-url x-host x-original-host x-real-host x-backend-host""",
    "it claims another source or a clearance": """
        forwarded x-forwarded x-forwarded-* x-forward-for x-forwarder-for
        x-original-forwarded-for x-originally-forwarded-for via cookie cookie2 x-real-ip
        x-client-ip client-ip true-client-ip x-true-client-ip x-cluster-client-ip
        x-remote-ip x-remote-addr remote-addr x-originating-ip x-source-ip x-user-ip
        x-proxyuser-ip proxy-client-ip wl-proxy-client-ip x-custom-ip-authorization
        x-envoy-external-address x-appengine-user-ip x-azure-clientip x-azure-socketip
        x-arr-clientip x-sucuri-clientip incap-client-ip ali-cdn-real-ip cdn-src-ip
        fastly-client-ip cf-connecting-ip cf-connecting-ipv6 cf-connecting-o2o
        cf-pseudo-ipv4 *bypass*""",
}.items()}


class HeaderError(ValueError):
    """A header that cannot be used. Its text never holds the value or the input."""


def _forbidden(name: str) -> str | None:
    # CGI-style servers read X_Real_IP and X-Real-IP as one header
    n = name.lower().replace("_", "-")
    for why, patterns in _FORBIDDEN.items():
        for p in patterns:
            bare = p.strip("*")
            if (bare in n if p[0] == "*" else
                    n.startswith(bare) if p[-1] == "*" else n == p):
                return why
    return None


def _checked(name, value, where: str) -> tuple[str, str]:
    if not isinstance(name, str) or not isinstance(value, str):
        raise HeaderError(f"{where}: the name and the value must be strings")
    if not _TOKEN_RE.fullmatch(name):
        raise HeaderError(f"{where}: not a valid header name")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise HeaderError(f"{where}: control character in the value of {name}")
    if not value.isascii():
        raise HeaderError(f"{where}: the value of {name} is not ASCII")
    value = value.strip(" ")
    if not value:
        raise HeaderError(f"{where}: {name} has no value")
    if len(value) > MAX_VALUE:
        raise HeaderError(f"{where}: the value of {name} is longer than {MAX_VALUE} characters")
    why = _forbidden(name)
    if why:
        raise HeaderError(f"{where}: {name} cannot be set: {why}")
    return name, value


def _split(text: str, where: str) -> tuple[str, str]:
    name, colon, value = text.partition(":")
    if not colon:
        raise HeaderError(f"{where}: expected 'Name: value'")
    return _checked(name, value, where)


class RequestHeaders:
    """A validated, non-empty set of headers."""

    def __init__(self, located: list[tuple[str, str, str]]):
        """``located`` holds (name, value, where it was given)."""
        self._pairs: dict[str, tuple[str, str]] = {}
        for name, value, where in located:
            name, value = _checked(name, value, where)
            if name.lower() in self._pairs:
                raise HeaderError(f"{where}: {name} is given twice")
            if len(self._pairs) == MAX_HEADERS:
                raise HeaderError(f"{where}: more than {MAX_HEADERS} headers")
            self._pairs[name.lower()] = (name, value)
        self._needles = _needles(self._pairs)

    def __repr__(self) -> str:
        return f"RequestHeaders({', '.join(self.names)})"

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self._pairs.values()]

    def found_in(self, text: str, known: str = "") -> bool:
        """Is a value in ``text``? One that is part of ``known`` gives nothing away."""
        plain, known = _plain(text)[0], _plain(known)[0]
        return any(needle in plain and needle not in known for needle in self._needles)

    def clean(self, value, key: str = ""):
        """``value`` with every recognised secret replaced, for storing or showing.

        Takes text, or a dict or list of it. Under ``status`` the protocol and code
        are kept. Under ``headers`` the names are cleaned too: a server chose them."""
        # All texts in one pass: a response may have thousands of tiny headers.
        texts: list[str] = []
        _walk(value, key, lambda t: texts.append(t.replace("\0", "")) or "")
        cleaned = iter(self._redact("\0".join(texts)).split("\0"))
        return _walk(value, key, lambda t: next(cleaned))

    def _redact(self, text: str) -> str:
        plain, where = _plain(text)
        spans = []
        for needle in self._needles:
            at = plain.find(needle)
            while at >= 0:
                spans.append((where[at], where[at + len(needle)]))
                at = plain.find(needle, at + len(needle))
        out, done = "", 0
        for start, end in sorted(spans):
            if start >= done:
                out += text[done:start] + REDACTED
            done = max(done, end)
        return out + text[done:]


def _walk(value, key: str, change):
    """A copy of ``value`` with ``change`` applied to every text that is not ours."""
    if isinstance(value, dict):
        return {_walk(k, "", change) if key == "headers" else k: _walk(v, k, change)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v, "", change) for v in value]
    if not isinstance(value, str):
        return value
    fixed = _STATUS_RE.match(value) if key == "status" else None
    keep = fixed.end() if fixed else 0
    return value[:keep] + change(value[keep:])


def request_lines(headers: RequestHeaders | None, default_agent: str) -> str:
    """The User-Agent line of a request, and the lines added after it."""
    pairs = dict(headers._pairs) if headers else {}
    agent = pairs.pop("user-agent", ("", default_agent))[1]
    return f"User-Agent: {agent}\r\n" + "".join(f"{n}: {v}\r\n" for n, v in pairs.values())


def parse_arguments(values: list[str]) -> RequestHeaders:
    """Read ``--header`` arguments: ``Name: value``, or ``@FILE`` with one per line."""
    located = []
    for number, text in enumerate(values, 1):
        where = f"--header {number}"
        if text.startswith("@"):
            located += _read_file(text[1:], where)
        else:
            located.append((*_split(text, where), where))
    return RequestHeaders(located)


def _read_file(path: str, where: str) -> list[tuple[str, str, str]]:
    try:
        with open(path, "rb") as f:
            data = f.read(_MAX_FILE + 1)
    except (OSError, ValueError) as e:
        # the path is not repeated: it is whatever followed "@"
        raise HeaderError(f"{where}: cannot read the file "
                          f"({getattr(e, 'strerror', None) or 'invalid path'})") from None
    if len(data) > _MAX_FILE:
        raise HeaderError(f"{where}: the file is larger than {_MAX_FILE // 1024} KB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HeaderError(f"{where}: the file is not UTF-8 text") from None
    out = []
    for number, line in enumerate(text.split("\n"), 1):
        line = line[:-1] if line.endswith("\r") else line
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        at = f"{where}, line {number} of the file"
        out.append((*_split(line, at), at))
    if not out:
        # an unset CI secret arrives as an empty file
        raise HeaderError(f"{where}: the file holds no header")
    return out


def from_python(headers) -> RequestHeaders | None:
    """Accept what a Python caller may pass: None, a mapping, or a list of pairs."""
    if headers is None or isinstance(headers, RequestHeaders):
        return headers
    if isinstance(headers, (str, bytes)):
        raise HeaderError("headers must be a mapping or a list of (name, value) pairs")
    try:
        items = list(headers.items() if isinstance(headers, Mapping) else headers)
    except TypeError:
        items = [None]
    if not all(isinstance(i, (tuple, list)) and len(i) == 2 for i in items):
        raise HeaderError("headers must be a mapping or a list of (name, value) pairs")
    return RequestHeaders([(n, v, f"header {i}") for i, (n, v) in enumerate(items, 1)]) \
        if items else None


# --- finding a value in text --------------------------------------------------

_STATUS_RE = re.compile(r"HTTP/[0-9.]+ +[0-9]{3}(?= |$)|ERROR: ")
# Spaces, as a server may have encoded or repeated them.
_SPACES_RE = re.compile(r"(?:\s|\+|%(?:25)?(?:20|09|0a|0d)|&#(?:32|x20);|&nbsp;|\\[nrt])+", re.I)
_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _plain(text: str) -> tuple[str, list[int]]:
    """``text`` in lower case with each run of spaces as one, and for each position
    in that (and its end) the position in ``text``."""
    parts, where, last = [], [], 0
    for m in _SPACES_RE.finditer(text):
        parts += text[last:m.start()], " "
        where += range(last, m.start() + 1)
        last = m.end()
    return "".join([*parts, text[last:]]).translate(_LOWER), [*where, *range(last, len(text) + 1)]


def _json(text: str) -> str:
    return json.dumps(text)[1:-1]


_ENCODINGS = (
    str,
    quote,
    lambda s: quote(s, safe=""),
    lambda s: quote(quote(s, safe=""), safe=""),
    lambda s: quote(s, safe="!'()*~"),                          # encodeURIComponent
    lambda s: quote(s, safe=";,/?:@&=+$#!'()*~"),               # encodeURI
    html.escape,
    lambda s: html.escape(s).replace("&#x27;", "&#39;").replace("&quot;", "&#34;"),
    _json,
    lambda s: _json(s).replace("/", "\\/"),
    lambda s: re.sub("[<>&']", lambda m: f"\\u{ord(m[0]):04x}", _json(s)),
)


def _secrets_in(name: str, value: str) -> set[str]:
    """The value, and the credentials inside it. A User-Agent holds none, and its
    words are ordinary ones."""
    found = {value}
    if name == "user-agent":
        return found
    scheme, _, credentials = value.partition(" ")
    credentials = credentials.strip()
    found |= {credentials, value.partition(":")[2].strip()}         # either may be empty
    found.update(quoted or bare for quoted, bare in
                 re.findall(r"""[\w-]+=(?:"([^"]*)"|([^\s,;"]+))""", value))
    if scheme.lower() == "basic":
        with contextlib.suppress(binascii.Error):
            pair = base64.b64decode(credentials + "==").decode("utf-8", "replace")
            found |= {pair, pair.partition(":")[2]}
    return found


def _needles(pairs: dict[str, tuple[str, str]]) -> set[str]:
    secrets = {s for name, (_, value) in pairs.items() for s in _secrets_in(name, value)
               if len(s) >= MIN_REDACTABLE}
    forms = {encode(s) for s in secrets for encode in _ENCODINGS}
    for s in secrets:
        b64 = base64.b64encode(s.encode()).decode().rstrip("=")
        forms |= {b64, quote(b64, safe=""), b64.replace("+", "-").replace("/", "_")}
    return {n for n in (_plain(f)[0] for f in forms) if len(n) >= MIN_REDACTABLE}


# --- which hosts may receive the headers --------------------------------------

def may_receive(scanned: str, host: str) -> bool:
    """May ``host``, reached by a redirect, get the headers meant for ``scanned``?

    Only its www form and its subdomains. Names beside it under the same domain may
    belong to strangers, and nothing offline tells reliably when they do."""
    from w4f.scanner import _same_host, wire_host
    if _same_host(scanned, host):
        return True
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(scanned.strip("[]"))
        return False
    a, b = (wire_host(h.lower()).lower() for h in (scanned, host))
    site = a.removeprefix("www.")
    # Under a shared suffix every subdomain is another customer's, www included.
    first, _, rest = site.partition(".")
    if site in _SHARED_SUFFIX or not rest or (first in _SLD_MARKERS and "." not in rest):
        return False
    return b == site or b.endswith("." + a)
