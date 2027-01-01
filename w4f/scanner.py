"""Probing: DNS, TLS handshake with SNI, one HTTP/1.1 GET. Never raises."""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
import time
from datetime import datetime, timezone

from w4f import request_headers as RH
from w4f.attribution import attribute
from w4f.exposure import (BLOCK_PAGE, INCONCLUSIVE, NOT_REFUSED, REQUEST_FILTER,
                          assess as _exposure_assess, cert_health as _cert_health,
                          cert_weak_crypto as _cert_weak_crypto)

log = logging.getLogger(__name__)

try:
    import dns.resolver
    import dns.reversename
    HAVE_DNS = True
    _DNS = dns
except ImportError:
    HAVE_DNS = False
    _DNS = None

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtensionOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

UA = ("Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36")


def valid_port(s: str) -> bool:
    """True iff ``s`` is a syntactically valid 1–65535 port string.

    Uses ``isdecimal`` (not ``isdigit``) and a length cap so ``int(s)`` is never
    reached for exotic digit text: ``isdigit`` is True for Unicode superscripts
    (``²``) and other non-decimal digits that ``int()`` rejects, and a digit
    string over CPython's 4300-char conversion limit makes ``int()`` raise —
    either would crash a caller that assumed ``isdigit`` implied ``int``-safe.
    """
    return s.isdecimal() and len(s) <= 5 and 0 < int(s) < 65536


def split_hostport(hostport: str, default_port: int = 443) -> tuple[str, int]:
    """Split ``host[:port]``, ``[v6]:port`` or a bare IPv6 literal.

    A bare IPv6 address (several colons, no brackets) is a host with no
    port; ``rpartition(":")`` used to misread its last group as a port. An
    explicit port that is out of range or not ``int``-safe falls back to the
    default rather than being carried through or raising.
    """
    h = hostport.strip()
    if h.startswith("["):
        end = h.find("]")
        if end > 0:
            host = h[1:end]
            rest = h[end + 1:]
            if rest.startswith(":") and valid_port(rest[1:]):
                return host, int(rest[1:])
            return host, default_port
    if h.count(":") == 1:
        host, _, port_s = h.partition(":")
        if host and valid_port(port_s):
            return host, int(port_s)
        return (host or h), default_port
    return h, default_port


def host_header(host: str, port: int) -> str:
    """Host header value: bracket IPv6, append a non-default port."""
    h = f"[{host}]" if ":" in host else host
    return h if port == 443 else f"{h}:{port}"


def wire_host(host: str) -> str:
    """The form of a target's name that belongs in SNI and Host.

    No trailing dot: it is DNS notation, and a strict server rejects a name that
    carries it. Non-ASCII names in IDNA form, as the ssl module sends in SNI."""
    h = host.rstrip(".")
    if h.isascii():
        return h
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


def _same_host(a: str, b: str) -> bool:
    """Two spellings of one host: letter case, trailing dot, IDNA, IPv6 text."""
    def key(h: str):
        h = wire_host(h.strip("[]").lower()).lower()
        try:
            return ipaddress.ip_address(h)
        except ValueError:
            return h
    return key(a) == key(b)


_INTERNAL_REDIRECT = "redirect to internal address refused"


def _connect_error_rank(e: Exception) -> int:
    """How much a failed connect says about the host (higher = more)."""
    if isinstance(e, ConnectionRefusedError):
        return 3
    if isinstance(e, socket.timeout):
        return 2
    if getattr(e, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH,
                                     errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
        return 0
    return 1


def _connect(address: tuple[str, int], timeout: float,
             public_only: bool = False) -> socket.socket:
    """``socket.create_connection`` that reports the most useful failure.

    The stdlib raises the LAST address's error. On a machine without IPv6
    that is "Network is unreachable" for every dual-stack host, which hides
    the IPv4 timeout or refusal that actually describes it.

    ``public_only`` refuses internal addresses at the moment of connecting, on
    the very address being dialled, so a name that resolved to a public address
    when it was checked cannot be re-pointed at an internal one (DNS rebinding).
    """
    host, port = address
    best: Exception | None = None
    for family, kind, proto, _, sockaddr in socket.getaddrinfo(
            host, port, 0, socket.SOCK_STREAM):
        if public_only and _is_internal_literal(sockaddr[0]):
            best = OSError(_INTERNAL_REDIRECT)
            break
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            if sock is not None:
                sock.close()
            if best is None or _connect_error_rank(e) > _connect_error_rank(best):
                best = e
    raise best or OSError("getaddrinfo returned no addresses")


def classify_error(msg: str) -> str:
    """Map a probe error message to a stable error class.

    The per-host ``error`` string contract is unchanged; this is the
    structured axis (v0.1.42). Categories: dns-*, conn-refused,
    tcp-timeout, network-unreachable, tls-timeout, tls-handshake, cert,
    http-timeout, redirect, http-protocol, upstream, other.
    """
    m = (msg or "").lower()
    if "dns did not resolve" in m:
        return "dns-error"
    if "connect failed" in m:
        if "timed out" in m or "timeout" in m:
            return "tcp-timeout"
        if "refused" in m:
            return "conn-refused"
        if ("network is unreachable" in m or "no route" in m
                or "errno 101" in m or "errno 113" in m):
            return "network-unreachable"
        if "certificate" in m:
            return "cert"
        return "connect"
    if "tls failed" in m:
        if "timed out" in m or "timeout" in m:
            return "tls-timeout"
        if "certificate" in m or "verify" in m:
            return "cert"
        if ("handshake" in m or "wrong version" in m or "alert" in m
                or "sslv3" in m or "tlsv1" in m):
            return "tls-handshake"
        return "tls"
    if m.startswith("error:") or "too many redirects" in m:
        if "too many redirects" in m or "redirect" in m:
            return "redirect"
        if "timed out" in m or "timeout" in m:
            return "http-timeout"
        if "connection reset" in m or "broken pipe" in m or "brokenpipe" in m:
            return "upstream"
        if "protocol" in m or "bad status" in m:
            return "http-protocol"
        return "http"
    if "refused" in m:
        return "conn-refused"
    if "timed out" in m or "timeout" in m:
        return "tcp-timeout"
    return "other"


def _dns_error_class(exc: Exception | None) -> str:
    """Classify a DNS failure beyond the blanket 'DNS did not resolve'."""
    if exc is None:
        return "dns-error"
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "nxdomain" in name or "non-existent" in msg or "does not exist" in msg:
        return "dns-nxdomain"
    if "noanswer" in name or "does not contain an answer" in msg:
        return "dns-noanswer"
    if "timeout" in name or "timed out" in msg:
        return "dns-timeout"
    if "nonameservers" in name or "no nameservers" in msg:
        return "dns-nonameserver"
    if getattr(exc, "errno", None) in (socket.EAI_NONAME, socket.EAI_NODATA):
        return "dns-nxdomain"
    if getattr(exc, "errno", None) == socket.EAI_AGAIN:
        return "dns-timeout"
    return "dns-error"


def _parse_ech_public_name(b64: str) -> str | None:
    """Extract the ECH public_name from an ECHConfigList (RFC 9460 `ech`
    SvcParam, base64). Returns the public_name or None. Never raises.

    ECHConfigList = uint16 len · ECHConfig*; ECHConfig = version(2) len(2)
    contents; for version 0xfe0d the contents are config_id(1) kem_id(2)
    public_key(len16·bytes) cipher_suites(len16·bytes) max_name_len(1)
    public_name(len8·bytes) extensions(len16·bytes). We read only the first
    config's public_name — the distinctive bit (e.g. `cloudflare-ech.com`).
    """
    import base64 as _b64
    import struct as _struct
    try:
        data = _b64.b64decode(b64)
        if len(data) < 6:
            return None
        p = 2                                    # skip list length
        version, length = _struct.unpack("!HH", data[p:p + 4]); p += 4
        contents = data[p:p + length]
        if version != 0xfe0d:
            return None
        q = 1 + 2                                # config_id + kem_id
        pk_len = _struct.unpack("!H", contents[q:q + 2])[0]; q += 2 + pk_len
        cs_len = _struct.unpack("!H", contents[q:q + 2])[0]; q += 2 + cs_len
        q += 1                                   # maximum_name_length
        pn_len = contents[q]; q += 1
        name = contents[q:q + pn_len].decode("ascii", "replace")
        return name or None
    except Exception:
        return None


def _valid_ips(values, version: int) -> list[str]:
    """Keep only entries that parse as an IP of the given version (4 or 6).

    An HTTPS-RR hint is server-controlled; dropping anything that is not a real
    address both sanitises the field and guarantees it is safe to render and to
    compare against netblocks later."""
    out: list[str] = []
    for v in values:
        if len(out) >= 8:                   # 8-cap: stop early, don't O(n²) over a
            break                           # hostile RR that lists thousands of hints
        v = v.strip()
        try:
            if ipaddress.ip_address(v).version == version and v not in out:
                out.append(v)
        except ValueError:
            pass
    return out[:8]


def _query_https_rr(host: str) -> dict | None:
    """Query the HTTPS (type 65) DNS record (RFC 9460) via dnspython; parse
    ALPN, ipv4hint/ipv6hint and ECH. Returns a dict, or None when there is no
    record or dnspython is absent. Never raises — one bounded, passive query.
    """
    if not HAVE_DNS:
        return None
    try:
        ans = _DNS.resolver.resolve(host, "HTTPS", lifetime=6)
    except Exception as e:
        log.debug("HTTPS RR lookup failed for %s: %s", host, e)
        return None
    out: dict = {"alpn": [], "ipv4hint": [], "ipv6hint": [],
                 "ech": False, "ech_public_name": None}
    # Everything here is server-controlled DNS text: strip control characters at
    # parse time (ANSI-escape injection via a hostile HTTPS RR), exactly as
    # headers/cookies/cert names are. Keep hints that still parse as IPs.
    try:
        for r in ans:
            text = r.to_text()
            m = re.search(r'alpn="([^"]+)"', text)
            if m:
                out["alpn"] = [sanitize_text(a)[:16] for a in m.group(1).split(",") if a][:8]
            m = re.search(r'ipv4hint="([^"]+)"', text)
            if m:
                out["ipv4hint"] = _valid_ips(m.group(1).split(","), 4)
            m = re.search(r'ipv6hint="([^"]+)"', text)
            if m:
                out["ipv6hint"] = _valid_ips(m.group(1).split(","), 6)
            m = re.search(r'ech(?:config)?="([^"]+)"', text)
            if m:
                out["ech"] = True
                pn = _parse_ech_public_name(m.group(1))
                out["ech_public_name"] = sanitize_text(pn)[:128] if pn else None
            break                                # first record is enough
    except Exception as e:                       # keep resolve() never-raise
        log.debug("HTTPS RR parse failed for %s: %s", host, e)
    if not any((out["alpn"], out["ipv4hint"], out["ipv6hint"], out["ech"])):
        return None
    return out


# A family that answered "there is none". Any other failure is not an answer.
_NO_SUCH_ADDRESS = ("dns-nxdomain", "dns-noanswer")


def _family_error(exc: Exception) -> str | None:
    """Error class when a lookup did not establish whether addresses exist."""
    if getattr(exc, "errno", None) == getattr(socket, "EAI_ADDRFAMILY", "absent"):
        return None                        # glibc: the name exists, this family does not
    cls = _dns_error_class(exc)
    return None if cls in _NO_SUCH_ADDRESS else cls


def resolve(host: str, per_family: bool = False) -> dict:
    """A+AAAA with PTR, and the CNAME chain. Never raises.

    On total DNS failure the returned dict carries ``dns_error`` (a class
    from :func:`_dns_error_class`) and ``dns_error_detail`` so callers can
    distinguish NXDOMAIN from no-answer (the classic apex-has-only-www
    case) from a resolver timeout — without collapsing them into one
    blanket message.

    ``family_errors`` (``{"AAAA": "dns-timeout"}``) is set when one address
    family could not be looked up, so ``ips`` may be incomplete. Without
    dnspython that takes ``per_family``, which asks for A and AAAA in separate
    calls: a combined getaddrinfo() succeeds as soon as either one does.
    """
    # ptr is kept as a flat list (every consumer still reads it); ptr_by_ip maps
    # each address to its OWN reverse DNS, so exposure can attribute a raw-origin
    # PTR to the specific IP it belongs to instead of to the name as a whole.
    out: dict = {"cname": [], "ips": [], "ptr": [], "ptr_by_ip": {}}
    dns_fail: Exception | None = None
    family_errors: dict[str, str] = {}
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None            # not an IP literal — fall through to name resolution
    if ip_obj is not None:
        ips = str(ip_obj)
        out["ips"] = [ips]
        ptrs: list[str] = []
        if HAVE_DNS:
            try:
                rev = _DNS.reversename.from_address(ips)
                ptrs = [str(r.target).rstrip(".") for r in _DNS.resolver.resolve(rev, "PTR")]
            except Exception as e:
                log.debug("PTR lookup failed for %s: %s", ips, e)
        else:
            # Degraded mode must reverse-resolve an IP-literal target too, or every
            # PTR origin signature (aws-ec2/ovh/hetzner/…) is silently off for
            # `--target <IP>` — a HOSTNAME that resolves to the same IP already gets
            # a PTR via gethostbyaddr below, so without this the two input forms
            # diverge. A reverse zone that echoes the IP is not a PTR.
            try:
                name = socket.gethostbyaddr(ips)[0].rstrip(".")
                if name and name.lower() != ips.lower():
                    ptrs = [name]
            except Exception as e:
                log.debug("gethostbyaddr failed for %s: %s", ips, e)
        if ptrs:
            out["ptr"].extend(ptrs)
            out["ptr_by_ip"][ips] = ptrs
        # The IP-literal branch returns before the shared sanitize tail, so sanitize
        # here too — a PTR is remote-controlled DNS text and the stdlib fallback
        # hands back the C string verbatim (same reason as the tail at the end).
        out["ptr"] = [sanitize_text(p) for p in out["ptr"]]
        out["ptr_by_ip"] = {k: [sanitize_text(p) for p in v]
                            for k, v in out["ptr_by_ip"].items()}
        return out
    if HAVE_DNS:
        try:
            for r in _DNS.resolver.resolve(host, "CNAME"):
                c = str(r.target).rstrip(".")
                if c.lower() != host.lower():
                    out["cname"].append(c)
        except Exception as e:
            log.debug("CNAME lookup failed for %s: %s", host, e)
            dns_fail = e
        for qtype in ("A", "AAAA"):
            try:
                ans = _DNS.resolver.resolve(host, qtype)
                for r in ans:
                    out["ips"].append(str(r))
                # The CNAME query above returns only the FIRST hop. A multi-hop
                # vanity chain hides the vendor suffix that lives at the FINAL hop
                # (www.bbc.com -> www.bbc.com.pri.bbc.com -> bbc.map.fastly.net),
                # so the default dnspython path would miss a vendor CNAME the
                # degraded AI_CANONNAME path catches. The A/AAAA answer's
                # canonical_name IS that final name — capture it too (genuine DNS,
                # a real delegation; identical to the first hop for a single-hop
                # host, so deduped). Keeps BOTH hops available to the matcher.
                canon = str(ans.canonical_name).rstrip(".")
                if (canon and canon.lower() != host.lower()
                        and canon not in out["cname"]):
                    out["cname"].append(canon)
            except Exception as e:
                log.debug("%s lookup failed for %s: %s", qtype, host, e)
                dns_fail = e
                if _family_error(e):
                    family_errors[qtype] = _family_error(e)
        for ip in out["ips"]:
            try:
                rev = _DNS.reversename.from_address(ip)
                ptrs = [str(r.target).rstrip(".") for r in _DNS.resolver.resolve(rev, "PTR")]
                out["ptr"].extend(ptrs)
                if ptrs:
                    # key canonically so exposure's ipaddress-based lookup matches
                    # regardless of the resolver's wire form (IPv4-mapped v6 etc.)
                    try:
                        key = str(ipaddress.ip_address(ip))
                    except ValueError:
                        key = ip
                    out["ptr_by_ip"][key] = ptrs
            except Exception as e:
                log.debug("PTR lookup failed for %s: %s", ip, e)
        if out["ips"]:                           # skip for a host that won't resolve
            https = _query_https_rr(host)
            if https:
                out["https"] = https
    else:
        for qtype, args in ((("A", (socket.AF_INET,)), ("AAAA", (socket.AF_INET6,)))
                            if per_family else (("", ()),)):
            try:
                for info in socket.getaddrinfo(host, None, *args):
                    ip = info[4][0]
                    if ip not in out["ips"]:
                        out["ips"].append(str(ip))
            except Exception as e:
                log.debug("getaddrinfo failed for %s: %s", host, e)
                dns_fail = e
                if qtype and _family_error(e):
                    family_errors[qtype] = _family_error(e)
        # Without dnspython there is no PTR at all otherwise, silently disabling
        # every ptr signature (the raw-origin detectors: aws-ec2/ovh/hetzner/
        # linode/vultr/scaleway/contabo/leaseweb) AND the origin-PTR exposure
        # heuristic. socket.gethostbyaddr uses the system resolver (same as the
        # getaddrinfo above), is bounded to one lookup per resolved IP, and never
        # raises out of here. A reverse zone that echoes the IP is not a PTR.
        for ip in out["ips"]:
            try:
                name = socket.gethostbyaddr(ip)[0].rstrip(".")
            except Exception as e:                # herror/gaierror (OSError) = no PTR
                log.debug("gethostbyaddr failed for %s: %s", ip, e)
                continue
            if name and name.lower() != ip.lower():
                out["ptr"].append(name)
                try:
                    key = str(ipaddress.ip_address(ip))
                except ValueError:
                    key = ip
                out["ptr_by_ip"][key] = [name]
    if family_errors:
        out["family_errors"] = family_errors
    if not out["ips"]:
        out["dns_error"] = _dns_error_class(dns_fail)
        out["dns_error_detail"] = str(dns_fail or "")
    if not out["cname"]:
        try:
            # getaddrinfo returns (family, type, proto, canonname, sockaddr);
            # only the canonical name is a string. info[0] is the AF enum.
            # AI_CANONNAME is REQUIRED: without it info[3] is "" and degraded
            # (no-dnspython) mode collects NO CNAME at all, silently disabling
            # every CNAME signature. With it, getaddrinfo follows the chain and
            # returns the final canonical name (e.g. www.prophaze.com ->
            # ddospro.kubewaf.com). rstrip the trailing dot some resolvers add,
            # to match the dnspython path (line ~201).
            for info in socket.getaddrinfo(host, None, flags=socket.AI_CANONNAME):
                canon = (info[3] or "").rstrip(".")
                # When a host has no CNAME, getaddrinfo echoes the query name
                # itself as the "canonical name" (example.org -> example.org).
                # That is NOT a delegation — appending it reports a host as its own CNAME.
                # Only a canonname that DIFFERS from the host is a real alias.
                if (canon and canon.lower() != (host or "").rstrip(".").lower()
                        and canon not in out["cname"]):
                    out["cname"].append(canon)
        except Exception as e:
            log.debug("canonical-name lookup failed for %s: %s", host, e)
    # CNAME/PTR are remote-controlled DNS text like every other probed field, but
    # the stdlib resolver fallbacks (getaddrinfo AI_CANONNAME, gethostbyaddr) hand
    # back the C string verbatim, so a hostile authoritative/reverse zone could
    # smuggle control/ANSI bytes into the terminal (dnspython presentation-escapes
    # its records, the stdlib paths do not). Sanitize once here so EVERY ingest path
    # is covered — consistent with headers/cert/title, which sanitize at parse.
    out["cname"] = [sanitize_text(c) for c in out["cname"]]
    out["ptr"] = [sanitize_text(p) for p in out["ptr"]]
    out["ptr_by_ip"] = {ip: [sanitize_text(p) for p in ps]
                        for ip, ps in out["ptr_by_ip"].items()}
    return out


def _extract_org(name) -> str:
    if name is None:
        return ""
    orgs = [sanitize_text(attr.value) for attr in name if attr.oid == NameOID.ORGANIZATION_NAME]
    return orgs[0] if orgs else ""


_SCT_OID = "1.3.6.1.4.1.11129.2.4.2"       # embedded CT timestamps (RFC 6962)
_CABF_POLICY_PREFIX = "2.23.140.1."        # CA/Browser Forum reserved policies


def _publicly_issued(cert) -> bool | None:
    """Does the leaf carry the marks browsers require of a public CA?

    Public leaves embed Certificate Transparency timestamps and/or assert a
    CA/Browser Forum policy. A private CA (corporate, inspection gateway) has no
    reason to do either. Unlike the issuer's name, this is not a word a private
    CA may happen to share with a public one. None when extensions are unreadable.

    This checks PRESENCE of the OID, not VALIDITY: it does not verify the SCT
    signature against a known CT log, nor that the policy OID is genuinely
    asserted. A re-signing box that copied an (even empty) SCT extension would
    read True. That is acceptable: this is a SOFT pin caveat, and the realistic
    inspection appliances (Fortinet/Zscaler/…) are already caught by name via
    `_INSPECTION_CA_ISSUERS`; full SCT validation needs the CT log list this
    offline, stdlib-only tool deliberately does not carry.
    """
    try:
        for ext in cert.extensions:
            if ext.oid.dotted_string == _SCT_OID:
                return True
            if ext.oid == ExtensionOID.CERTIFICATE_POLICIES and any(
                    p.policy_identifier.dotted_string.startswith(_CABF_POLICY_PREFIX)
                    for p in ext.value):
                return True
        return False
    except Exception:
        return None


def _parse_cert(der: bytes) -> dict | None:
    if not HAVE_CRYPTO:
        return {"note": "cryptography not installed; install python3-cryptography for cert details"}
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as e:
        return {"note": f"cert parse failed: {e}"}

    def _name(n):
        if n is None:
            return ""
        parts = []
        for attr in n:
            oid = attr.oid
            if oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME,
                       NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.COUNTRY_NAME):
                parts.append(f"{oid._name}={sanitize_text(attr.value)}")
        return ", ".join(parts)

    def _oid_str(oid):
        return getattr(oid, "_name", None) or oid.dotted_string

    subject = cert.subject
    issuer = cert.issuer
    san = ""
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = sanitize_text(", ".join(ext.value.get_values_for_type(x509.DNSName)))
    except Exception:
        pass
    try:
        pub = cert.public_key()
        key_size = getattr(pub, "key_size", 0)
        key_type = pub.__class__.__name__.replace("PublicKey", "")
    except Exception:
        key_size, key_type = 0, ""
    try:
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        spki_sha = hashes.Hash(hashes.SHA256())
        spki_sha.update(spki)
        spki_sha256 = spki_sha.finalize().hex()
    except Exception:
        spki_sha256 = ""

    # cryptography >= 42 exposes not_valid_before_utc; older builds only have
    # the tz-naive not_valid_before. getattr avoids an AttributeError that the
    # bare except would otherwise swallow (silently degrading the cert dict).
    # Normalize the fallback to aware UTC so the days_remaining math below
    # works with an aware `now`.
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    if nb.tzinfo is None:
        nb = nb.replace(tzinfo=timezone.utc)
    if na.tzinfo is None:
        na = na.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return {
        "publicly_issued": _publicly_issued(cert),
        "subject": _name(subject) or "(empty)",
        "issuer": _name(issuer) or "(empty)",
        "issuer_org": _extract_org(issuer),
        "subject_org": _extract_org(subject),
        "san": san,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "days_remaining": (na - now).days,
        "serial": format(cert.serial_number, "x"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "spki_sha256": spki_sha256,
        "signature": _oid_str(cert.signature_algorithm_oid),
        "key_type": key_type,
        "key_size": key_size,
        "chain_verified": None,  # filled by caller
    }


def _cert_names(cert: dict) -> list[str]:
    """DNS names the cert vouches for: its SANs, or the subject CN if it has no
    SAN (legacy). Lowercased, de-duplicated, order preserved."""
    san = cert.get("san")
    names = san if isinstance(san, list) else [s for s in str(san or "").replace(" ", "").split(",") if s]
    if not names:
        # RFC 6125 says ignore the CN whenever a SAN is present; we only reach
        # the CN fallback when there is NO usable DNS SAN (a SAN-less legacy cert,
        # or an IP/email-only-SAN cert), so a modern cert with real DNS SANs never
        # falls through here. Erring to the CN there yields a correct match or a
        # correct cert_mismatch — it never masks a real exposure.
        m = re.search(r"(?:^|,)\s*(?:cn|commonname)\s*=\s*([^,]+)", str(cert.get("subject", "")), re.I)
        if m:
            names = [m.group(1).strip()]
    seen, out = set(), []
    for n in names:
        n = str(n).strip().lower().rstrip(".")
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _name_matches(host: str, pattern: str) -> bool:
    """RFC 6125 name match: exact, or a left-most single-label wildcard.

    ``*.example.com`` matches ``api.example.com`` but NOT ``example.com`` (no
    bare match) nor ``a.b.example.com`` (one label only). The wildcard is only
    honoured in the left-most label.

    Deliberately NOT public-suffix-constrained: ``*.com`` matches ``foo.com``
    here, whereas RFC 6125 §6.4.3 / CA-B practice forbid a wildcard spanning a
    registrable-domain boundary. w4f is offline and carries no Public Suffix
    List by design (the no-third-party-data rule), so there is no boundary to
    check. This is the SAFE direction: it only ever returns True (suppressing a
    cert_mismatch), never a false non-match, so it cannot manufacture a false
    ORIGIN_EXPOSED — and no public CA issues a ``*.<tld>`` cert anyway. Do not
    "fix" it by adding a PSL; that would break the offline contract.
    """
    if pattern == host:
        return True
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        suffix = pattern[1:]                       # ".example.com"
        if host.endswith(suffix):
            left = host[: -len(suffix)]
            return bool(left) and "." not in left   # exactly one extra label
    return False


def cert_covers_host(host: str, cert: dict) -> bool | None:
    """Does this certificate vouch for ``host``? None when it can't be decided
    (no cert names, or an IP-literal host — IP SANs are a separate matter)."""
    host = (host or "").lower().strip(".")
    try:
        ipaddress.ip_address(host)
        return None                                # IP literal: out of scope here
    except ValueError:
        pass
    # a Unicode (U-label) host is compared against the cert's punycode A-labels
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            pass                                   # leave as-is; never raise
    names = _cert_names(cert or {})
    if not names:
        return None
    return any(_name_matches(host, n) for n in names)


def _unverified_ctx() -> ssl.SSLContext:
    """Public-API unverified context (fingerprinting needs to read certs that
    chain validation would reject — self-signed, expired, wrong hostname).

    ssl._create_unverified_context() is a private API; the documented public
    equivalent is a default context with verification disabled. This is
    intentional for a fingerprinting tool — the cert is evidence, not trust.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_probe(host: str, port: int, path: str, timeout: float, do_http: bool,
              headers: RH.RequestHeaders | None = None) -> dict:
    """One SNI TLS handshake + optional GET (http/1.1 ALPN). Never raises."""
    extra = {"headers": headers} if headers else {}
    out: dict = {"port": port, "mtls": False, "http": None, "tls_error": None}
    ctx = ssl.create_default_context()
    verified = False
    sock = None
    try:
        sock = _connect((host, port), timeout=timeout)
    except Exception as e:
        out["tls_error"] = f"connect failed: {e}"
        return out
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        try:
            with ctx.wrap_socket(sock, server_hostname=host) as ts:
                sock = None  # ownership moved to ts
                verified = True
                _collect_tls(ts, out)
                out["chain_verified"] = True
                # passive HTTP/2 SETTINGS observation (read-only; the server
                # sends it unprompted after an h2 handshake). Guarded so it can
                # never disturb the GET, which uses a separate connection.
                if out.get("alpn") == "h2":
                    _capture_h2_settings(ts, out)
            # GET over a SEPARATE http/1.1-only connection: if the first
            # handshake negotiated h2, an HTTP/1.1 request on that socket gets
            # a binary HTTP/2 frame back, which reads as garbage. Do it only
            # AFTER the handshake connection is closed (single-threaded
            # servers block on the first socket otherwise).
            if do_http:
                http = http_get(host, port, path, timeout, **extra)
                out["http"] = http
                if not out.get("mtls") and http.get("status", "").startswith("ERROR"):
                    # TLS 1.3 mTLS: server asks for the client cert AFTER the
                    # handshake, so the alert lands on the first app data.
                    if "certificate required" in http["status"].lower():
                        out["mtls"] = True
            return out
        except ssl.SSLError as e:
            msg = str(e).lower()
            if "certificate required" in msg or "certificate required" in getattr(e, "strerror", ""):
                out["mtls"] = True
            else:
                log.debug("TLS verification failed for %s:%s: %s", host, port, e)
            # fall through: retry unvalidated to still grab the cert
            if sock is not None:
                try:
                    sock.close()  # don't leak the failed-verification socket
                except Exception:
                    pass
            try:
                sock = _connect((host, port), timeout=timeout)
                ctx2 = _unverified_ctx()
                ctx2.set_alpn_protocols(["h2", "http/1.1"])
                try:
                    with ctx2.wrap_socket(sock, server_hostname=host) as ts:
                        sock = None  # ownership moved to ts
                        _collect_tls(ts, out)
                        out["chain_verified"] = False
                        # same passive h2 SETTINGS observation on the unverified
                        # retry, so a host with a bad cert still gets it
                        if out.get("alpn") == "h2":
                            _capture_h2_settings(ts, out)
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
                # Close the handshake connection BEFORE the HTTP GET: a
                # single-threaded server blocks on the first connection's
                # socket while we open a second one, and the second then
                # times out. Never hold one connection across another.
                if do_http:
                    http = http_get(host, port, path, timeout, **extra)
                    out["http"] = http
                    if "certificate required" in http.get("status", "").lower():
                        out["mtls"] = True
            except Exception as e2:
                if not out.get("tls_error"):
                    out["tls_error"] = f"tls failed: {e2}"
    except Exception as e:
        if sock is not None:
            try:
                sock.close()  # non-SSLError failure (timeout/OSError) — don't leak
            except Exception:
                pass
        log.debug("TLS probe failed for %s:%s: %s", host, port, e)
        out["tls_error"] = f"tls failed: {e}"
    out["chain_verified"] = verified if "chain_verified" not in out else out["chain_verified"]
    return out


_H2_SETTINGS = {1: "HEADER_TABLE_SIZE", 2: "ENABLE_PUSH", 3: "MAX_CONCURRENT_STREAMS",
                4: "INITIAL_WINDOW_SIZE", 5: "MAX_FRAME_SIZE", 6: "MAX_HEADER_LIST_SIZE"}
_H2_FRAMES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
              5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}
_H2_MAX_FRAMES = 32  # a preface is a few frames; bound a hostile frame chain


def parse_http2_settings(data: bytes) -> dict | None:
    """Parse a server's HTTP/2 connection preface into a passive fingerprint.

    A server sends its preface — a SETTINGS frame, usually with a connection-level
    WINDOW_UPDATE — unprompted as the first frames of the connection (RFC 7540
    3.5), so this reads only what the server volunteers: no request, no client
    preface. Returns ``{"settings": {name: value}, "window_update": int (if any),
    "frame_order": [name, ...], "fingerprint": "<settings>|<window_update>|<frames>"}``
    — the three parts an Akamai-style server h2 fingerprint keys on (SETTINGS in
    the server's order, the window increment, and the frame-type sequence), which
    discriminate between edges better than the SETTINGS values alone. Returns None
    for an empty/short/malformed buffer or a SETTINGS ACK (no parameters). An
    unknown setting id is kept under its number so a vendor-specific parameter is
    still observed.
    """
    if not data or len(data) < 9:
        return None
    off, n = 0, len(data)
    settings: dict = {}
    settings_raw: list = []       # (id, value) in the server's order
    frame_order: list = []        # frame type ids in order
    window_update = None
    while off + 9 <= n and len(frame_order) < _H2_MAX_FRAMES:
        length = int.from_bytes(data[off:off + 3], "big")
        ftype = data[off + 3]
        stream = int.from_bytes(data[off + 5:off + 9], "big") & 0x7fffffff
        body = off + 9
        if body + length > n:
            break  # truncated frame — stop at the clean boundary
        frame_order.append(ftype)
        if ftype == 0x4 and stream == 0 and length > 0 and length % 6 == 0 and not settings_raw:
            for i in range(body, body + length, 6):
                sid = int.from_bytes(data[i:i + 2], "big")
                val = int.from_bytes(data[i + 2:i + 6], "big")
                settings[_H2_SETTINGS.get(sid, str(sid))] = val
                settings_raw.append((sid, val))
        elif ftype == 0x8 and stream == 0 and length == 4 and window_update is None:
            window_update = int.from_bytes(data[body:body + 4], "big") & 0x7fffffff
        off = body + length
    if not settings_raw:
        return None
    settings_fp = ",".join(f"{sid}:{val}" for sid, val in settings_raw)
    frames_fp = "-".join(str(t) for t in frame_order)
    out: dict = {
        "settings": settings,
        "frame_order": [_H2_FRAMES.get(t, str(t)) for t in frame_order],
        "fingerprint": f"{settings_fp}|{window_update if window_update is not None else ''}|{frames_fp}",
    }
    if window_update is not None:
        out["window_update"] = window_update
    return out


def _capture_h2_settings(ts: ssl.SSLSocket, out: dict) -> None:
    """Passively record the server's HTTP/2 SETTINGS as an observation (out['http2']).

    Reads only (the server sends SETTINGS unprompted after the h2 handshake), on a
    short bounded timeout, fully guarded: any failure or a server that waits for
    the client preface simply leaves ``http2`` absent and never disturbs the rest
    of the probe. The socket is closed right after, and the GET uses a separate
    connection, so the temporary read timeout affects nothing else.
    """
    try:
        try:
            # a conformant server flushes SETTINGS in its handshake flight, so it
            # arrives within ~1 RTT; a short bound captures nearly every real host
            # while not stalling a full second-plus on an h2 server that stays
            # silent waiting for the (never-sent) client preface.
            ts.settimeout(0.75)
        except Exception:
            return
        data = ts.recv(4096)
        parsed = parse_http2_settings(data)
        if parsed:
            out["http2"] = parsed
    except Exception:
        pass  # observation only — never let it affect the probe


def _collect_tls(ts: ssl.SSLSocket, out: dict) -> None:
    out["tls_version"] = ts.version()
    cipher = ts.cipher()
    out["cipher"] = cipher[0] if cipher else None
    out["alpn"] = ts.selected_alpn_protocol()
    der = ts.getpeercert(binary_form=True)
    if der:
        out["cert"] = _parse_cert(der)


# Statuses a WAF uses to refuse a request. Seeing one on a NORMAL GET means
# the block page is already in front of us — no active probe needed.
_BLOCKING_STATUS = ("403", "406", "418", "419", "429", "494", "501", "503")
_BLOCK_BODY_MAX = 65536


def status_is_blocking(status_line: str) -> bool:
    """True when an HTTP status line carries a refusal code."""
    parts = (status_line or "").split()
    return len(parts) > 1 and parts[1] in _BLOCKING_STATUS


def _is_blocking_status(data: bytes) -> bool:
    """True when the status line of a raw response carries a blocking code."""
    return status_is_blocking(data.split(b"\r\n", 1)[0].decode("latin-1", "replace"))


# Spelled out instead of asking ipaddress for is_global / is_private: their
# answers differ between Python releases, and a guard must not.
_INTERNAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "168.63.129.16/32",         # a cloud platform's host service, on a public address
))
# Global unicast is 2000::/3. Everything outside it (loopback, link-local,
# site-local, unique-local, multicast, unassigned) is internal, and so are these.
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_INTERNAL_V6 = tuple(ipaddress.ip_network(n) for n in (
    "2001::/23", "2001:db8::/32", "3fff::/20"))


def _embedded_ipv4(ip) -> list:
    """IPv4 addresses an IPv6 address stands for, if it is a transition form.

    A packet to one of these ends up at the IPv4 address inside it, so that is
    the address to judge. Teredo carries two: its server and the client."""
    if ip.version == 4:
        return []
    n = int(ip)
    low = n & 0xFFFFFFFF
    if n >> 32 in (0, 0xFFFF, 0x0064FF9B << 64) and n > 1:
        found = [low]                                # compatible, mapped, NAT64
    elif n >> 112 == 0x2002:
        found = [(n >> 80) & 0xFFFFFFFF]             # 6to4
    elif n >> 96 == 0x20010000:
        found = [(n >> 64) & 0xFFFFFFFF, low ^ 0xFFFFFFFF]
    else:
        return []
    return [ipaddress.IPv4Address(v) for v in found]


def _is_internal_literal(h: str) -> bool:
    """True for localhost or a private/loopback/link-local/reserved IP literal.

    Catches the lenient IPv4 forms the socket layer (inet_aton/getaddrinfo)
    accepts but the strict ipaddress parser rejects — 127.1, decimal
    2130706433, octal 017700000001, hex 0x7f.1 — each of which connects to
    127.0.0.1. Matching only the canonical form let a hostile redirect reach a
    loopback service through any of these shorthands.
    """
    h = (h or "").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    bare = h.split("%")[0].strip("[]")
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        try:                       # lenient IPv4 shorthands (same parse the socket uses)
            ip = ipaddress.ip_address(socket.inet_aton(bare))
        except (OSError, ValueError, UnicodeError):
            return False
    v4 = [ip] if ip.version == 4 else _embedded_ipv4(ip)
    if v4:
        return any(a in net for a in v4 for net in _INTERNAL_V4)
    return ip not in _GLOBAL_V6 or any(ip in net for net in _INTERNAL_V6)


def _host_resolves_internal(h: str) -> bool:
    """True if `h` is an internal literal OR resolves (DNS) to any internal
    address. A redirect target is a hostname as often as a literal; a name that
    points at an internal service (`internal.attacker.example` -> 10.0.0.1) is
    the same SSRF hole as a loopback literal, so check the resolved address too.
    A name that does not resolve is not internal (the connection would fail
    anyway). A rebind between this check and the connect is caught by
    ``_connect(public_only=True)``.
    """
    if _is_internal_literal(h):
        return True
    bare = (h or "").split("%")[0].strip("[]")
    try:
        infos = socket.getaddrinfo(bare, None)
    except (OSError, UnicodeError):
        return False
    return any(_is_internal_literal(info[4][0]) for info in infos)


def _should_retry_unverified(status: str) -> bool:
    """Whether a failed GET warrants one unverified retry.

    The first GET validates the chain; a bank's self-signed / untrusted-root
    cert fails it, but the headers are still fingerprint evidence, so we retry
    once WITHOUT validation. The one certificate error we must NOT retry is
    ``certificate required``: that is the SERVER demanding a CLIENT cert (mTLS,
    trap #3), and an unverified retry hits the identical post-handshake alert
    and collects nothing — so skip it, leaving exactly one GET to the mTLS
    endpoint (the status still carries the alert, so mTLS is still detected).
    """
    if not status.startswith("ERROR"):
        return False
    s = status.lower().replace("_", " ")
    return "certificate" in s and "certificate required" not in s


def http_get(host: str, port: int, path: str, timeout: float,
             max_redirects: int = 5, headers: RH.RequestHeaders | None = None) -> dict:
    """One HTTP/1.1 GET, following redirects (apex -> www -> ...).

    Many hosts 301 from the bare domain to www and only the *final*
    response carries the WAF (Akamai Kona on www.example-news.com, Cloudflare on
    www.example-registrar.com, ...). Probing the apex alone would fingerprint the
    redirector, not the edge. Follows up to max_redirects hops; the final
    response is returned with the redirect chain recorded.

    ``headers`` go to the scanned host, and to a host a redirect leads to only if
    it may have them and its certificate verifies. The response comes back as it
    was received: what a server echoes is removed when the result is stored.
    """
    def _req(h: str, p: int, pth: str, verified: bool) -> str:
        mine = headers if headers and (_same_host(h, host) or (
            verified and RH.may_receive(host, h))) else None
        return (
            f"GET {pth} HTTP/1.1\r\n"
            f"Host: {host_header(h, p)}\r\n"
            f"{RH.request_lines(mine, UA)}"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )

    # Whether the target itself is internal is judged on the address the FIRST
    # connection actually reached, not on a fresh lookup: the target controls its
    # own DNS, so one extra internal A record would otherwise switch the guard off.
    peer: list[str] = []
    guard = False

    def _once(verify: bool, h: str, p: int, pth: str) -> dict:
        sock = None
        try:
            # (the keyword is passed only when armed, so the first hop is unchanged)
            sock = (_connect((h, p), timeout=timeout, public_only=True) if guard
                    else _connect((h, p), timeout=timeout))
            if not peer:
                try:
                    peer.append(sock.getpeername()[0])
                except (OSError, AttributeError):
                    peer.append(h)
            ctx = ssl.create_default_context() if verify else _unverified_ctx()
            ctx.set_alpn_protocols(["http/1.1"])
            with ctx.wrap_socket(sock, server_hostname=h) as ts:
                sock = None  # ownership moved to ts; the with closes it
                ts.settimeout(timeout)
                ts.sendall(_req(h, p, pth, verify).encode())
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = ts.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                # A blocking-shaped status means the WAF answered the NORMAL
                # request with its own page — the vendor is named in a body
                # we would otherwise throw away (the loop above stops at the
                # header terminator). Keep reading only in that case: no
                # extra request, and an ordinary 200 costs nothing. FortiWeb
                # puts its <title> at the end of a ~39KB page, hence 64KB.
                if _is_blocking_status(data) and len(data) < _BLOCK_BODY_MAX:
                    while len(data) < _BLOCK_BODY_MAX:
                        try:
                            chunk = ts.recv(8192)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        data += chunk
            parsed = parse_http_response(data)
            return {"status": parsed["status"], "headers": parsed["headers"],
                    "set-cookie-list": parsed["set-cookie-list"],
                    "title": parsed["title"], "head_text": parsed["head_text"],
                    "body_text": parsed["body_text"]}
        except Exception as e:
            if sock is not None:
                try:
                    sock.close()  # don't leak a failed-verification socket
                except Exception:
                    pass
            return {"status": f"ERROR: {e}", "headers": {}, "set-cookie-list": []}

    def _probe(verify: bool, h: str, p: int, pth: str) -> dict:
        result = _once(verify, h, p, pth)
        if _should_retry_unverified(result["status"]):
            # Chain not trusted from this client — headers are still
            # fingerprint evidence, so retry without validation (but not for a
            # client-cert-required alert, which the retry cannot satisfy).
            result = _once(False, h, p, pth)
        return result

    cur_host, cur_port, cur_path = host, port, path
    prev_host = host
    probed_host = cur_host
    redirects: list[str] = []
    result: dict = {"status": "ERROR: no response", "headers": {}, "set-cookie-list": []}
    for _hop in range(max_redirects + 1):
        # The host whose response `result` holds. cur_host advances to the next
        # hop (line below) BEFORE the loop may end by exhausting max_redirects on
        # a still-3xx response, so final_host must name what we actually probed,
        # not an un-probed hop we were only pointed at.
        probed_host = cur_host
        result = _probe(True, cur_host, cur_port, cur_path)
        if result["status"].startswith("ERROR"):
            if _INTERNAL_REDIRECT in result["status"]:
                result["redirects"], result["final_host"] = redirects, prev_host
            return result
        loc = (result.get("headers") or {}).get("location", "")
        if loc and result["status"].startswith(("HTTP/1.1 3", "HTTP/1.0 3", "HTTP/2 3")):
            redirects.append(loc)
            echoed = headers is not None and headers.found_in(loc, wire_host(host))
            if loc.startswith("https://"):
                from urllib.parse import urlparse
                u = urlparse(loc)
                # `.port` is a property that RAISES ValueError on an out-of-range
                # (:99999) or non-numeric (:abc) port — read it guarded, before any
                # state change, or a hostile/misconfigured redirect escapes http_get
                # (which never raises), mislabels a TLS success as a TLS failure, and
                # silently drops all HTTP fingerprinting for the host. Treat a bad
                # port like an unparseable Location: stop, keep the current response.
                try:
                    nxt_port = u.port or 443
                except ValueError:
                    break
                nxt = u.hostname or cur_host
                # Following would hand the value over, in the request line or
                # already in the DNS lookup.
                if echoed and not _same_host(nxt, host):
                    result["redirect_stopped"] = "its address contains a --header value"
                    break
                # A hostile target must not steer the scanner at internal
                # services via a redirect: refuse a hop to a local/private
                # address unless the original target was itself one.
                guard = not _is_internal_literal(peer[0] if peer else host)
                if guard and _host_resolves_internal(nxt):
                    result["status"] = f"ERROR: {_INTERNAL_REDIRECT}"
                    result["redirects"] = redirects
                    result["final_host"] = cur_host
                    return result
                prev_host, cur_host = cur_host, nxt
                cur_port = nxt_port
                cur_path = u.path or "/"
                if u.query:
                    cur_path += "?" + u.query
            elif loc.startswith("/"):
                if echoed and not _same_host(cur_host, host):
                    result["redirect_stopped"] = "its address contains a --header value"
                    break
                cur_path = loc
            else:
                break  # unparseable location, keep what we have
            continue
        break

    result["redirects"] = redirects
    result["final_host"] = probed_host
    return result


# --- direct origin fetch (--check-origin only) --------------------------------
#
# Deliberately not http_get(): that one resolves the name itself, follows
# redirects and drops a 200 body. Here the address is fixed by the caller, one
# GET is sent, and nothing it returns can steer a second one.

ORIGIN_BODY_MAX = 65536             # decoded body bytes kept for comparison
_ORIGIN_HEAD_MAX = 65536
# Raw bytes per response. Above the body cap because chunk framing costs bytes
# too: one-byte chunks need six raw bytes for each body byte.
_ORIGIN_RAW_MAX = 8 * ORIGIN_BODY_MAX
_MAX_INTERIM_RESPONSES = 5          # 100/103 heads tolerated before the real one

# Documentation addresses (RFC 5737, RFC 3849): never assigned, so nothing may
# answer there. One per family, since the two can take different paths out.
EGRESS_CONTROL_ADDRESS = "192.0.2.1"
EGRESS_CONTROL_ADDRESS_V6 = "2001:db8::1"


def _time_left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout("deadline exceeded")
    return left


def _fetch_error_kind(e: BaseException) -> str:
    """Stable class of a failed direct fetch, so no caller parses error text.

    The two alerts are the only handshake failures that say *why* the server
    refused; every other TLS error stays the generic ``tls-failure``.
    """
    if isinstance(e, ssl.SSLCertVerificationError):
        return "cert-verify"
    if isinstance(e, ssl.SSLError):
        # `reason` is None when Python's table predates the OpenSSL build
        text = f"{e.reason or ''} {e}".upper().replace(" ", "_")
        if "ALERT_CERTIFICATE_REQUIRED" in text:
            return "client-cert-required"
        if "UNRECOGNIZED_NAME" in text:
            return "sni-rejected"
        if isinstance(e, (ssl.SSLEOFError, ssl.SSLZeroReturnError)) or "UNEXPECTED_EOF" in text:
            return "closed"
        return "tls-failure"
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, ConnectionError):
        return "closed"
    if getattr(e, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH,
                                     errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
        return "network-unreachable"
    if isinstance(e, ValueError):
        return "malformed"
    return "other"


class _DeadlineReader:
    """Buffered reads from a TLS socket under one deadline and one byte budget.

    The time left is recomputed before every read, so a server sending one byte
    at a time cannot restart the clock."""

    def __init__(self, ts: ssl.SSLSocket, deadline: float):
        self.ts, self.deadline = ts, deadline
        self.buf = bytearray()
        self.received = 0

    def fill(self) -> bool:
        """Read more; False on a clean close. Raises on anything else."""
        if self.received >= _ORIGIN_RAW_MAX:
            raise ValueError("response exceeds the raw size limit")
        self.ts.settimeout(_time_left(self.deadline))
        chunk = self.ts.recv(8192)
        self.received += len(chunk)
        self.buf += chunk
        return bool(chunk)

    def line(self, limit: int) -> bytes | None:
        """Next line without its ending, or None when the stream ends first."""
        scanned = 0
        while True:
            i = self.buf.find(b"\n", scanned)
            if 0 <= i <= limit:
                line = bytes(self.buf[:i])
                del self.buf[:i + 1]
                return line.rstrip(b"\r")
            if len(self.buf) > limit:
                raise ValueError("line too long")
            scanned = len(self.buf)
            if not self.fill():
                return None

    def move(self, n: int, into: bytearray) -> bool:
        """Append exactly ``n`` bytes to ``into``; False if the stream ends first."""
        while n > 0:
            if not self.buf and not self.fill():
                return False
            part = self.buf[:n]
            del self.buf[:len(part)]
            into += part
            n -= len(part)
        return True


def _read_response_head(reader: _DeadlineReader) -> bytes | None:
    """Final response head, past any 1xx. None when the peer closed first."""
    for _ in range(_MAX_INTERIM_RESPONSES + 1):
        lines: list[bytes] = []
        size = 0
        while True:
            line = reader.line(_ORIGIN_HEAD_MAX)
            if line is None:
                return None
            if not lines and not re.match(rb"HTTP/[0-9](?:\.[0-9])? +[0-9]{3}(?: |$)", line):
                raise ValueError("not an HTTP response")
            if not line:
                break
            lines.append(line)
            size += len(line) + 2
            if size > _ORIGIN_HEAD_MAX:
                raise ValueError("response head too large")
        code = lines[0].split()[1]
        if not code.startswith(b"1") or code == b"101":
            return b"\r\n".join(lines)
    raise ValueError("too many interim responses")


def _read_response_body(reader: _DeadlineReader, code: int, headers: dict,
                        body: bytearray) -> tuple[bool, bool]:
    """Decode the body into ``body`` up to the cap. Returns (complete, capped).

    ``body`` is filled in place so that whatever arrived before an exception
    survives it. Complete means the framing said so: a length reached, a final
    chunk, or a clean TLS close. Anything else may be a truncated page.
    """
    def room() -> int:
        return ORIGIN_BODY_MAX - len(body)

    if code in (204, 304):
        return True, False
    coding = headers.get("transfer-encoding", "").strip().lower()
    if coding == "chunked":
        while True:
            line = reader.line(1024)
            if line is None:
                return False, False
            token = line.split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", token):
                raise ValueError("bad chunk size")
            size = int(token, 16)
            if size == 0:
                return True, False
            if size > room():
                return False, reader.move(room(), body)
            if not reader.move(size, body):
                return False, False
            if reader.line(2) != b"":
                raise ValueError("bad chunk ending")
    if coding and coding != "identity":
        reader.move(room(), body)           # still encoded: never called complete
        return False, False
    if "content-length" in headers:
        lengths = {v.strip() for v in headers["content-length"].split(",")}
        value = lengths.pop()
        if lengths or not re.fullmatch(r"[0-9]{1,18}", value):
            raise ValueError("bad content-length")
        if int(value) > room():
            return False, reader.move(room(), body)
        return reader.move(int(value), body), False
    if not reader.move(room(), body):
        return True, False
    more = bool(reader.buf) or reader.fill()
    return not more, more


def _cert_from_stdlib(peer: dict) -> dict:
    """The fields of :func:`_parse_cert` that ``getpeercert()`` can supply.

    Only a verified handshake yields any. ``publicly_issued`` stays None: the
    marks it stands for are not readable this way."""
    def _name(rdns) -> str:
        return ", ".join(f"{k}={sanitize_text(v)}" for rdn in rdns or () for k, v in rdn)

    def _org(rdns) -> str:
        return ", ".join(sanitize_text(v) for rdn in rdns or () for k, v in rdn
                         if k == "organizationName")

    return {
        "publicly_issued": None,
        "subject": _name(peer.get("subject")) or "(empty)",
        "issuer": _name(peer.get("issuer")) or "(empty)",
        "issuer_org": _org(peer.get("issuer")),
        "subject_org": _org(peer.get("subject")),
        "san": sanitize_text(", ".join(v for k, v in peer.get("subjectAltName") or ()
                                       if k == "DNS")),
    }


def _html_title(body: bytes) -> str:
    """First <title>, by plain searches: the regex in parse_http_response
    backtracks quadratically over a 64 KB body of unclosed tags."""
    low = body.lower()
    start = low.find(b"<title")
    opened = low.find(b">", start) if start >= 0 else -1
    end = low.find(b"</title", opened) if opened >= 0 else -1
    if end < 0:
        return ""
    text = body[opened + 1:min(end, opened + 301)].decode("latin-1")
    return sanitize_text(" ".join(text.split()))


def fetch_at(host: str, port: int, addr: str, addr_port: int, path: str = "/",
             timeout: float = 8.0, verify_first: bool = True,
             allow_internal: bool = False,
             headers: RH.RequestHeaders | None = None) -> dict:
    """One GET for ``https://host:port``+``path``, sent to ``addr:addr_port``.

    SNI and Host are the target's own (see :func:`wire_host`); only the address differs from what DNS
    would give. ``timeout`` is the budget for the WHOLE exchange: connect, both
    handshakes when the certificate does not verify, and the read. Redirects are
    returned, never followed. Never raises.

    ``phase`` is how far it got: ``connect``, ``tls`` (the address answered TCP),
    ``request`` (TLS is up, no response head yet) or ``done``. ``error_kind`` is
    set whenever the phase is not ``done`` (see :func:`_fetch_error_kind`, plus
    ``bad-address``, ``internal-refused`` and ``reconnect-failed``). A body that
    fails part-way is still ``done``, with ``body_error`` set.

    ``body`` holds raw bytes for comparison. It must not reach a result tree.
    """
    out: dict = {
        "address": addr, "port": addr_port, "phase": "connect",
        "error_kind": None, "error": "", "tls_version": None,
        "leaf_sha256": None, "chain_verified": None, "cert": None,
        "status": "", "status_code": None, "headers": {}, "set-cookie-list": [],
        "title": "", "head_text": "", "bytes_received": 0,
        "body": b"", "body_complete": False, "body_capped": False, "body_error": None,
    }
    host = wire_host(host)
    deadline = time.monotonic() + timeout

    def fail(e: BaseException | str, kind: str | None = None) -> dict:
        out["error"] = sanitize_text(e)[:300]
        out["error_kind"] = kind or (_fetch_error_kind(e) if isinstance(e, BaseException)
                                     else "other")
        return out

    try:
        ipaddress.ip_address(addr)          # a name would be resolved behind our back
    except ValueError:
        return fail("not an IP address", "bad-address")
    if not allow_internal and _is_internal_literal(addr):
        return fail("internal address refused", "internal-refused")

    def dial() -> socket.socket:
        # Half the budget first: a lost SYN is retried once, a refusal is not.
        try:
            return _connect((addr, addr_port), timeout=_time_left(deadline) / 2,
                            public_only=not allow_internal)
        except socket.timeout:
            return _connect((addr, addr_port), timeout=_time_left(deadline),
                            public_only=not allow_internal)

    ts = None
    for verify in ((True, False) if verify_first else (False,)):
        try:
            sock = dial()
        except Exception as e:
            # A second dial that fails does not make the address unreachable:
            # it completed a TCP connection a moment ago.
            return fail(e, "reconnect-failed" if out["phase"] == "tls" else None)
        out["phase"] = "tls"
        try:
            ctx = ssl.create_default_context() if verify else _unverified_ctx()
            ctx.set_alpn_protocols(["http/1.1"])
            sock.settimeout(_time_left(deadline))
            # A close without close_notify must be told apart from a finished
            # body, so ragged EOFs are not suppressed.
            ts = ctx.wrap_socket(sock, server_hostname=host, suppress_ragged_eofs=False)
            break
        except ssl.SSLCertVerificationError as e:
            sock.close()
            out["chain_verified"] = False
            fail(e)
        except Exception as e:
            sock.close()
            return fail(e)
    if ts is None:
        return out
    out["error"], out["error_kind"] = "", None
    if verify:
        out["chain_verified"] = True

    with ts:
        out["phase"] = "request"
        reader = _DeadlineReader(ts, deadline)
        try:
            out["tls_version"] = ts.version()
            der = ts.getpeercert(binary_form=True)
            if der:
                out["leaf_sha256"] = hashlib.sha256(der).hexdigest()
                out["cert"] = (_parse_cert(der) if HAVE_CRYPTO or not verify
                               else _cert_from_stdlib(ts.getpeercert() or {}))
            send_error = None
            try:
                ts.settimeout(_time_left(deadline))
                ts.sendall((f"GET {path} HTTP/1.1\r\n"
                            f"Host: {host_header(host, port)}\r\n"
                            f"{RH.request_lines(headers, UA)}"
                            "Accept: */*\r\n"
                            "Connection: close\r\n\r\n").encode())
            except OSError as e:
                # TLS 1.3 reports a missing client certificate after the
                # handshake, so the reason for a failed write may be waiting to
                # be read.
                if _fetch_error_kind(e) != "closed":
                    return fail(e)
                send_error = e
            try:
                head = _read_response_head(reader)
            except socket.timeout as e:
                return fail(send_error or e)
            finally:
                out["bytes_received"] = reader.received
            if head is None:
                return fail("connection closed before a response", "closed")
            parsed = parse_http_response(head + b"\r\n\r\n")
            out.update({k: parsed[k] for k in ("status", "headers", "set-cookie-list")})
            out["head_text"] = sanitize_text(parsed["head_text"])
            out["status_code"] = int(head.split(None, 2)[1])
            out["phase"] = "done"
        except Exception as e:
            return fail(e)
        body = bytearray()
        try:
            out["body_complete"], out["body_capped"] = _read_response_body(
                reader, out["status_code"], out["headers"], body)
        except Exception as e:
            out["body_error"] = _fetch_error_kind(e)
        out["bytes_received"] = reader.received
        out["body"] = bytes(body)
        out["title"] = _html_title(out["body"])
    return out


def egress_ignores_destination(host: str, port: int, timeout: float = 8.0,
                               version: int = 4) -> bool:
    """Does something on OUR path answer TLS for an address nobody owns?

    Some egress proxies route by SNI and ignore the destination IP. Behind one,
    every address appears to serve (or refuse) the site. So: one handshake to a
    documentation address with the target's SNI, and no request. Any TLS-level
    reply counts, a refusal included, since nothing legitimate can send one.
    The answer holds for this host, port and IP ``version`` only.
    """
    host = wire_host(host)
    control = EGRESS_CONTROL_ADDRESS_V6 if version == 6 else EGRESS_CONTROL_ADDRESS
    deadline = time.monotonic() + timeout
    try:
        sock = _connect((control, port), timeout=timeout)
    except OSError:
        return False
    with sock:
        ctx = _unverified_ctx()
        ctx.set_alpn_protocols(["http/1.1"])
        try:
            sock.settimeout(_time_left(deadline))
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
        except OSError as e:
            return isinstance(e, ssl.SSLError) and _fetch_error_kind(e) != "closed"


# Confidence weights per signal category (0-100 total). These are the
# default; a vendor rule can override with its own "weights" dict.
CONF_WEIGHTS = {
    "netblock": 30,  # IP ownership is hard to spoof
    "cert": 25,      # cert issuance is authoritative
    "cname": 20,     # DNS delegation is intentional
    "ptr": 15,       # can be generic or missing
    "headers": 7,    # weak alone — anyone can set a header
    "http2": 7,      # passive h2 SETTINGS fingerprint of the TLS-terminating
                     # stack — a corroborator/tie-breaker, NOT hard evidence:
                     # nginx/Envoy-based stacks collide across vendors, so it
                     # never outweighs netblock/cert/cname/ptr. PROVISIONAL
                     # weight — the final value (and whether it may tip the
                     # weak-close-call rule for trap #12's two-distinctive-CDN
                     # case) must be set from a live diverse sweep; no vendor
                     # ships an `http2` signature until that calibration lands.
    "cookies": 3,    # weakest — easily fabricated
}

# Signal categories strongest-first — the order verdict['categories'] is
# reported in, so a reader sees what the verdict actually rests on
# ("netblock+cert" is hard evidence, "headers" alone is spoofable).
CONF_CATEGORY_ORDER = ["netblock", "cert", "cname", "ptr", "headers", "http2", "cookies"]


def fingerprint(result: dict, clean=None) -> list[dict]:
    """Ranked vendor matches with the signals that matched.

    Matching reads the response as received. ``clean`` filters only the text quoted
    as evidence, and does so before it is cut to 60 characters.

    The HTTP layer lives under result['tls']['http'] (probe_one stores the
    whole tls dict), NOT at the top level — reading result.get('http') was a
    bug that silently disabled ALL header/cookie matching (F5, cookie-based
    vendors, etc.). Also accept the mirrored top-level form for compat.
    """
    from w4f.vendors import VENDORS, vendor_nets

    show = clean or str
    http_layer = (result.get("tls") or {}).get("http") or result.get("http") or {}
    headers = dict(http_layer.get("headers") or {})
    # expose the HTTP status as a pseudo-header so rules can match on it
    # (e.g. aws-waf = 403 + x-cache: Error from cloudfront). None when no GET.
    status = http_layer.get("status") or ""
    if status:
        # Match the code whether or not a reason phrase follows it: a valid
        # "HTTP/1.1 403" (no phrase) must set _status too, or a reason-phrase-less
        # CloudFront+AWS-WAF 403 is silently missed while status_is_blocking
        # (which splits on whitespace) still gates the block path — the two
        # parsers must agree. Anchor the trailing side to space-OR-end.
        m = re.search(r"\s(\d{3})(?:\s|$)", status)
        if m:
            headers["_status"] = m.group(1)
    set_cookies = http_layer.get("set-cookie-list") or []
    cert = result.get("cert") or {}
    # A cert vendor signal is a claim about ISSUANCE ("cert issuance is
    # authoritative", weight 25): match only the ISSUER (the CA that signed),
    # never the SUBJECT. The subject CN is the host's own name and the subject
    # O is customer-settable, so including them let a customer cert whose
    # hostname/org merely CONTAINED a vendor word (fastly-reviews.example.com,
    # O=Fastly Fan Club) forge a weight-25 misattribution. Issuer-only.
    if (cert.get("publicly_issued") is False
            and pin_trust_warning(cert, result.get("chain_verified"))):
        # A re-signed certificate names whoever re-signed it, not the host's edge
        # (a Cloudflare Gateway issuer is not evidence of a Cloudflare CDN).
        cert = {}
    cert_text = " ".join([
        str(cert.get("issuer", "")), str(cert.get("issuer_org", "")),
    ]).lower()
    cnames = " ".join(c.rstrip(".") for c in result.get("cname", [])).lower()
    # The ECH public_name (HTTPS RR, RFC 9460) is a vendor-owned delegation
    # hostname much like a CNAME (e.g. cloudflare-ech.com names the ECH edge).
    # It is matched below by its OWN check against each vendor's cname regex —
    # NOT folded into `cnames` — so the evidence line names it honestly
    # (`ech-public-name: …`, never a blank `cname:`) and the match surface is
    # explicit rather than silently widening every cname rule's input.
    _https = result.get("https") or {}
    _pn = _https.get("ech_public_name")
    _ech_pn = _pn.strip().rstrip(".").lower() if isinstance(_pn, str) else ""
    ptrs = " ".join(result.get("ptr", [])).lower()
    # Passive HTTP/2 SETTINGS fingerprint of the TLS-terminating stack, captured
    # for free during the handshake (result['tls']['http2']['fingerprint'], a
    # string like "1:4096,3:100|...|4"). Matched ONLY by a vendor's dedicated
    # `http2` rule, as a corroborator/tie-breaker — see CONF_WEIGHTS["http2"].
    _h2 = (result.get("tls") or {}).get("http2")
    h2fp = str(_h2.get("fingerprint") or "") if isinstance(_h2, dict) else ""
    ips = []
    for ip in result.get("ips", []):
        try:
            ips.append((ip, ipaddress.ip_address(ip)))
        except ValueError:
            pass
    # NOTE: HTTPS-RR ipv4hint/ipv6hint are deliberately NOT fed into netblock
    # matching. A hint is host-published text that is (a) not the address the
    # client actually connected to and (b) as spoofable as the `server` header,
    # so letting it carry netblock weight would both manufacture cross-vendor
    # edge candidates and disarm the ranges_contradict calibration (trap #10).
    # They stay a pure observation (result["https"], shown on the https line).
    # Globally routable addresses only — the range check can judge a vendor's
    # published ranges against these; a private/CGNAT-only host says nothing.
    public_ips = [addr for _, addr in ips if addr.is_global]

    matches = []
    for name, rules in VENDORS.items():
        evidence = []
        # Structured mirror of `evidence`, recorded where the category is
        # already known so the attribution layer never has to re-parse the
        # formatted strings. Additive: `evidence` keeps its exact shape.
        items: list[dict] = []
        cats: set[str] = set()
        matched_hdr_names: set[str] = set()   # which header NAMES matched
        for hname, hre in rules.get("headers", {}).items():
            # A trailing "*" is a PREFIX match against any header name:
            # "x-tyk-*" matches x-tyk-request-id, x-tyk-api-key, ... Exact
            # keys stay exact (arvancloud lesson: a glob never fires against
            # the exact lookup — but a prefix is a real, useful match).
            if hname.endswith("*"):
                prefix = hname[:-1].lower()
                for hk, hv in headers.items():
                    if hk.lower().startswith(prefix) and (
                            hre is None or re.search(hre, hv, re.I)):
                        detail = f"{show(hk)}: {show(hv)[:60]}"
                        evidence.append(f"header {detail}")
                        items.append({"category": "headers", "detail": detail})
                        cats.add("headers")
                        matched_hdr_names.add(hk.lower())
            else:
                val = headers.get(hname)
                if val is None:
                    continue
                if hre is None or re.search(hre, val, re.I):
                    detail = f"{hname}: {show(val)[:60]}"
                    evidence.append(f"header {detail}")
                    items.append({"category": "headers", "detail": detail})
                    cats.add("headers")
                    matched_hdr_names.add(hname.lower())
        for cre in rules.get("cookies", []):
            for cval in set_cookies:
                if re.search(cre, cval):
                    detail = show(cval)[:60]
                    evidence.append(f"cookie: {detail}")
                    items.append({"category": "cookies", "detail": detail})
                    cats.add("cookies")
        cre = rules.get("cert")
        if cre and re.search(cre, cert_text):
            evidence.append(f"cert: {cert.get('issuer_org') or cert.get('issuer')}")
            items.append({"category": "cert",
                          "detail": str(cert.get('issuer_org') or cert.get('issuer'))})
            cats.add("cert")
        cname_re = rules.get("cname")
        if cname_re and re.search(cname_re, cnames):
            first = (result.get("cname") or [""])[0]
            evidence.append(f"cname: {first}")
            items.append({"category": "cname", "detail": first})
            cats.add("cname")
        # ECH public_name (HTTPS RR) as a cname-class signal, matched ONLY by a
        # vendor's dedicated `ech` rule — NOT every vendor's cname regex. An ECH
        # public_name is a string the host sets unilaterally in its own config
        # (unlike a CNAME, which the vendor must honour to serve traffic), so it
        # is confined to explicitly-vetted ECH-provider identities
        # (cloudflare-ech.com). Only when a real CNAME did not already claim
        # this vendor (no double-count); reported under its own honest label.
        ech_re = rules.get("ech")
        if ech_re and _ech_pn and "cname" not in cats and re.search(ech_re, _ech_pn):
            evidence.append(f"ech-public-name: {_ech_pn}")
            items.append({"category": "cname", "detail": f"ech public_name {_ech_pn}"})
            cats.add("cname")
        ptr_re = rules.get("ptr")
        if ptr_re and re.search(ptr_re, ptrs):
            first = (result.get("ptr") or [""])[0]
            evidence.append(f"ptr: {first}")
            items.append({"category": "ptr", "detail": first})
            cats.add("ptr")
        h2_re = rules.get("http2")
        if h2_re and h2fp and re.search(h2_re, h2fp):
            evidence.append(f"http2 fp: {h2fp[:60]}")
            items.append({"category": "http2", "detail": h2fp[:60]})
            cats.add("http2")
        in_vendor_range = False
        for net in vendor_nets(name):
            for ip, addr in ips:
                if addr in net:
                    evidence.append(f"netblock: {ip} in {net}")
                    items.append({"category": "netblock", "detail": f"{ip} in {net}"})
                    cats.add("netblock")
                    in_vendor_range = True
                    break
        if evidence and _required_signals_ok(rules, headers, set_cookies,
                                             cert_text, cnames, ptrs,
                                             [ip for ip, _ in ips]):
            weights = {**CONF_WEIGHTS, **(rules.get("weights") or {})}
            conf = sum(weights.get(c, 0) for c in cats)
            match = {"vendor": name, "signals": len(evidence),
                     "confidence": min(conf, 100),
                     "categories": [c for c in CONF_CATEGORY_ORDER if c in cats],
                     "evidence": evidence, "evidence_items": items}
            # How the vendor sits in front of the origin — this is what
            # decides whether an interception route can target one IP at all.
            # Absent for vendors sold BOTH ways (Imperva Incapsula vs
            # SecureSphere); there only an observed block page can say which.
            if rules.get("deployment"):
                match["deployment"] = rules["deployment"]
            # Range-mismatch calibration. A vendor flagged ranges_complete
            # publishes its FULL edge address space (Cloudflare, Fastly,
            # CloudFront). A real edge of theirs is caught by netblock on its
            # own ranges — and a real edge on an UNCOMMON IP (Cloudflare BYOIP,
            # Fastly serving GitHub Pages on GitHub's own range) still answers
            # with the vendor's DISTINCTIVE operational headers (cf-ray,
            # x-served-by, x-amz-cf-id). So the only shape that cannot be
            # confirmed is a match resting on the GENERIC `server` header ALONE
            # — no distinctive header, no cookie — on a public IP in none of
            # the ranges: a Server string anyone can set, which a real edge
            # would pair with its operational headers. Fire the calibration
            # only there, so a BYOIP / partner-network edge is never flagged.
            if (rules.get("ranges_complete")
                    and not (cats & {"netblock", "cert", "cname", "ptr", "cookies"})
                    and matched_hdr_names <= {"server"}
                    and public_ips and not in_vendor_range):
                match["ranges_contradict"] = True
                note = (f"note: a header claims {name}, but no IP is in "
                        f"{name}'s published ranges — cannot confirm {name}'s "
                        f"edge (set header, misconfiguration, or an uncommon "
                        f"edge IP such as BYOIP)")
                match["evidence"].append(note)
                match["evidence_items"].append(
                    {"category": "headers", "detail": note})
            matches.append(match)

    # Rank by CONFIDENCE, not evidence count. Ranking by len(evidence) let a
    # vendor matched only by several headers (all one category, 7% total)
    # outrank one proven by a netblock (30%) — so a Cloudflare-fronted host
    # running a Kong gateway summarised as "kong (7%)" with cloudflare
    # demoted to a secondary line. Signal count breaks ties, then the name
    # so the order is stable across runs.
    matches.sort(key=lambda m: (-m["confidence"], -m["signals"], m["vendor"]))
    return matches


_REQ_NET_CACHE: dict[int, list] = {}  # id(requires netblock spec) -> compiled nets


def _required_signals_ok(rules: dict, headers: dict, set_cookies: list,
                         cert_text: str, cnames: str, ptrs: str, ips: list) -> bool:
    """AND/OR-gate for multi-signal rules via the optional ``requires`` field.

    The base fingerprint loop ORs every signal kind within a vendor — a
    single matching header is enough to fire. That is right for most vendors
    but dangerously loose for composite rules (e.g. aws-waf must not fire on
    *any* 403; it needs an AWS-specific marker too).

    ``requires`` is a list of alternatives; the vendor fires if ANY one of
    them is satisfied (OR across alternatives). Each alternative is either a
    single signal spec, or a list of specs that must ALL match (AND within
    a list):

        {"requires": [
            # alternative 1: CloudFront+WAF shape — both must match
            [{"kind": "header", "name": "_status", "re": r"403"},
             {"kind": "header", "name": "x-cache", "re": r"error from cloudfront"}],
            # alternative 2: ALB/API-GW shape — x-amz-id presence is enough
            {"kind": "header", "name": "x-amz-id"},
        ]}

    Supported kinds: header, cookie, cert, cname, ptr, netblock.
    """
    reqs = rules.get("requires")
    if not reqs:
        return True

    def _spec_ok(spec: dict) -> bool:
        kind = spec["kind"]
        if kind == "header":
            val = headers.get(spec["name"])
            if val is None:
                return False
            return not spec.get("re") or bool(re.search(spec["re"], val, re.I))
        if kind == "cookie":
            return any(re.search(spec["re"], c) for c in set_cookies)
        if kind == "cert":
            return bool(re.search(spec["re"], cert_text))
        if kind == "cname":
            return bool(re.search(spec["re"], cnames))
        if kind == "ptr":
            return bool(re.search(spec["re"], ptrs))
        if kind == "netblock":
            # compile once per spec object (a signature's nets list is stable for
            # the process) — a large list (google-gfe has ~400) is otherwise
            # recompiled on every gated host that reaches this branch.
            nets = _REQ_NET_CACHE.get(id(spec))
            if nets is None:
                nets = [ipaddress.ip_network(n) for n in spec["nets"]]
                _REQ_NET_CACHE[id(spec)] = nets
            for ip in ips:
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if any(addr.version == n.version and addr in n for n in nets):
                    return True
            return False
        return False

    for alt in reqs:
        if isinstance(alt, list):
            if all(_spec_ok(s) for s in alt):
                return True
        else:
            if _spec_ok(alt):
                return True
    return False


_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Unicode bidi controls + zero-width / format characters. ANSI (C0/C1) stripping
# does not touch these — they are legitimate code points — but a cert field is
# real Unicode (unlike latin-1 headers), so a hostile issuer/SAN can embed a
# right-to-left override (U+202E) to REORDER how its name renders in the
# terminal / --md / --html report (Trojan-Source, CVE-2021-42574), or a
# zero-width space to hide a lookalike. A fingerprinter's job is to show the
# name as it IS, so drop them: LRM/RLM/ZW* (200b-200f), embeddings/overrides
# (202a-202e), word-joiner/invisibles (2060-2064), isolates (2066-2069), BOM.
_BIDI_ZW_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def sanitize_text(value) -> str:
    """Strip control characters from server-controlled text.

    Headers, cookies, titles and cert names come from the remote host and are
    later printed to a terminal / written to reports. Raw ESC/BEL/CSI bytes
    would let a hostile target rewrite the operator's screen (ANSI escape
    injection), so they never leave the parser. Unicode bidi/zero-width controls
    (a Trojan-Source reorder of a cert name) are dropped for the same reason.
    """
    # tab/CR/LF become spaces (a lone "\n" survives the CRLF header split and
    # would forge extra lines in --md/terminal output); other controls go.
    out = _CTRL_RE.sub("", str(value).replace("\t", " ").replace("\r", " ")
                       .replace("\n", " "))
    return _BIDI_ZW_RE.sub("", out)


def parse_http_response(data: bytes) -> dict:
    """Parse a raw HTTP/1.x response (head + body bytes) into a dict.

    Pure function — no I/O — so it is directly unit-testable. Returns:
    {status, headers, set-cookie-list, head_text, body_text, title}
    """
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        # RFC 7230 §3.5: a robust parser accepts bare-LF line endings. Some
        # appliances, embedded WAFs and misconfigured origins terminate with
        # "\n\n" not "\r\n\r\n"; without this fallback the whole response is
        # swallowed into `head` with no line split, so EVERY header, cookie and
        # title is lost and a WAF/CDN-fronted host fingerprints as "unknown edge"
        # — a silent false-negative (the trap #6 "whole fleet looks unprotected"
        # class), never a false-positive.
        head, sep, body = data.partition(b"\n\n")
    # split on LF and strip a trailing CR, so CRLF and bare-LF parse identically
    lines = [ln.rstrip("\r") for ln in head.decode("latin-1", "replace").split("\n")]
    status = sanitize_text(lines[0]) if lines else ""
    headers: dict[str, str] = {}
    set_cookie_list: list[str] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            k, v = sanitize_text(k.strip().lower()), sanitize_text(v.strip())
            if not k:                       # a ":"-only or ":value" line has no name
                continue
            if k == "set-cookie":
                set_cookie_list.append(v)
            else:
                # Repeated header fields are combined by comma, per RFC 7230
                # §3.2.2 — the ONLY exception is Set-Cookie (handled above). A
                # plain last-wins would silently drop a vendor marker that a
                # downstream proxy appended as its own line: `Via`/`X-Cache`/
                # `Cache-Status` are append-per-hop, so e.g. `Via: 1.1 google`
                # followed by `Via: 1.1 varnish` would lose the google marker.
                # The vendor regexes for these fields already expect the joined
                # form (e.g. google-cloud's `(?:^|,\s*)1\.1 google(?:,|$)`).
                headers[k] = v if k not in headers else headers[k] + ", " + v
    head_text = head.decode("latin-1", "replace").lower()
    body_lower = body[:65536].decode("latin-1", "replace").lower()
    # extract the title from the ORIGINAL body (case preserved, for display)
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body[:65536].decode("latin-1", "replace"),
                  re.I | re.S)
    if m:
        title = sanitize_text(re.sub(r"\s+", " ", m.group(1)).strip())
    return {
        "status": status,
        "headers": headers,
        "set-cookie-list": set_cookie_list,
        "head_text": head_text,
        "body_text": body_lower,
        "title": title,
    }


# CAs that belong to a TLS-INSPECTION middlebox rather than to a public trust
# program. Seeing one means something BETWEEN w4f and the target re-signed the
# connection, so the certificate, the SPKI pin and any block page describe that
# box — not the target's edge. This matters most for the pin: w4f's headline
# output is "the value an app's custom pinner compares against", and a re-signed
# chain silently yields the middlebox's pin instead.
_INSPECTION_CA_ISSUERS = (
    "fortinet", "zscaler", "blue coat", "bluecoat", "proxysg", "palo alto",
    "netskope", "forcepoint", "sophos", "mcafee web gateway", "skyhigh",
    "cisco umbrella", "opendns", "kaspersky", "bitdefender", "mitmproxy",
)


def detect_interception(cert: dict, block: dict | None = None) -> dict | None:
    """Flag a connection re-signed by a TLS-inspection middlebox.

    Returns {by, evidence} or None. This never changes the vendor verdict —
    attributing the middlebox to the target would fingerprint the scanner's
    own network on every host it scans, which is the opposite of useful.
    """
    issuer = f"{cert.get('issuer_org') or ''} {cert.get('issuer') or ''}".lower()
    for ca in _INSPECTION_CA_ISSUERS:
        if ca in issuer:
            return {"by": ca,
                    "evidence": f"cert issuer: {cert.get('issuer_org') or cert.get('issuer')}"}
    if block and block.get("interception"):
        return {"by": block.get("vendor", ""),
                "evidence": f"block page: {block.get('title', '')}"}
    return None


# Well-known PUBLIC trust-program CAs, by a distinctive issuer substring. The
# inverse of the inspection list: a leaf whose issuer matches NONE of these,
# yet whose chain verified against the LOCAL store, did not come from a public
# CA — the tell of a TLS-inspection middlebox re-signing the connection (or a
# private-PKI host). Curated, not exhaustive: an obscure but genuinely public
# regional CA that is missing here yields a soft "verify the issuer" caveat, not
# a false accusation. Lowercase; matched as a substring of "<issuer_org>
# <issuer_cn>".
_PUBLIC_CA_MARKERS = (
    "digicert", "let's encrypt", "lets encrypt", "isrg", "sectigo", "comodo",
    "globalsign", "godaddy", "starfield", "google trust services", "gts ca",
    "amazon", "microsoft", "entrust", "actalis", "certainly", "ssl.com",
    "buypass", "zerossl", "identrust", "geotrust", "thawte", "rapidssl",
    "usertrust", "cloudflare", "apple public", "trustwave", "quovadis",
    "secom trust", "d-trust", "swisssign", "harica", "certum", "e-tugra",
    "telia", "gandi", "wotrus", "certigna", "gdca", "cfca", "firmaprofesional",
    "camerfirma", "verisign", "network solutions",
    "t-telesec", "telekom security", "deutsche telekom",
)


def pin_trust_warning(cert: dict, chain_verified) -> str | None:
    """Soft caveat: the leaf's issuer is not a recognized public CA on a chain
    that verified LOCALLY — the generic tell of TLS inspection that the fixed
    vendor list (:data:`_INSPECTION_CA_ISSUERS`) misses for an unlisted corporate
    or container gateway. The SPKI pin and certificate then describe the
    re-signer, not the host, so the headline pin is silently wrong.

    This is NOT an interception verdict and never changes the vendor attribution
    (a transparent proxy forwards the real site's headers, so a header/netblock
    verdict may still be correct) — it only flags the cert/pin as unverifiable
    against a public trust anchor so a consumer checks the issuer before pinning.
    Returns None for: an unverified/self-signed chain (a separate, already-shown
    signal), a known inspection vendor (the hard path owns it), or a public-CA
    issuer.
    """
    if chain_verified is not True:
        return None
    issuer = f"{cert.get('issuer_org') or ''} {cert.get('issuer') or ''}".strip().lower()
    subject = f"{cert.get('subject_org') or ''} {cert.get('subject') or ''}".strip().lower()
    if not issuer or issuer == subject:        # self-signed leaf is not a re-sign
        return None
    if any(ca in issuer for ca in _INSPECTION_CA_ISSUERS):
        return None                            # detect_interception already owns this
    # `publicly_issued` (CT/CABF marks) is authoritative and OVERRIDES the
    # issuer-name allowlist. The name list is consulted ONLY when the marks are
    # unreadable (None). Do NOT "fix" this to fall back to the name on a False:
    # the name list intentionally contains CDN names (e.g. "cloudflare") that a
    # re-signing gateway impersonates, which is the exact false positive the
    # marks exist to overrule (see test_gateway_sharing_a_public_ca_name_is_caught
    # — a leaf issued "Cloudflare, Inc." with no SCT must still warn). A genuine
    # public CA that merely did not EMBED its SCTs is the rare cost; a forged-name
    # gateway reading "public" is the vulnerability we refuse to reopen.
    public = cert.get("publicly_issued")
    if public is None:
        public = any(ca in issuer for ca in _PUBLIC_CA_MARKERS)
    if public:
        return None
    name = cert.get("issuer_org") or cert.get("issuer") or "?"
    return (f"issuer {name!r} could not be confirmed as a public CA; the chain verified "
            "only against the local trust store, so this connection may be "
            "TLS-inspected — the SPKI pin and certificate may belong to a "
            "middlebox, not the host. Verify the issuer before pinning.")


def match_block_page(title: str, head_text: str, body_text: str, status: str) -> dict | None:
    """Match a WAF block page by its <title> / body markers.

    Pure function so the signature table is unit-testable without sockets.
    Returns {vendor, title, status} or None when nothing matches.
    """
    t = title.lower()
    blocking = status_is_blocking(status)
    for name, rule in _block_rules():
        # A rule flagged needs_block_status keys on a marker the vendor emits on
        # EVERY response (Imperva's incap_ses cookie, Wordfence's asset string),
        # not on block-page content — so it only indicates a block when the HTTP
        # status is itself a refusal. The passive caller already gates the whole
        # match on status_is_blocking; --verify does NOT (a 200 block page like
        # SecureSphere must still match), so without this per-rule gate those two
        # markers fire on a healthy 200 passthrough and get booked as a provoked
        # block (trap #8, surviving on the verify path). A block-specific rule
        # (block-page title/body) is left unflagged and still matches at any status.
        if rule.get("needs_block_status") and not blocking:
            continue
        if "title" in rule and not re.search(rule["title"], t):
            continue
        if any(m not in body_text for m in rule.get("body", ())):
            continue
        if "body_any" in rule and not any(m in body_text for m in rule["body_any"]):
            continue
        if any(m not in head_text for m in rule.get("head", ())):
            continue
        out = {"vendor": rule.get("vendor", name), "title": title, "status": status}
        if rule.get("interception"):
            out["interception"] = True
        if rule.get("deployment"):
            out["deployment"] = rule["deployment"]
        return out
    return None


def _block_rules() -> list[tuple[str, dict]]:
    """(vendor, rule) pairs ordered by priority, built once from the table.

    Order is load-bearing: specific rules must beat generic ones (an Imperva
    SecureSphere page also contains an incident id; a CloudFront error is
    only an AWS WAF block when it says "Request blocked."). Vendors declare
    `priority` explicitly rather than relying on file discovery order.
    """
    global _BLOCK_RULE_CACHE
    if _BLOCK_RULE_CACHE is None:
        from w4f.vendors import VENDORS
        pairs: list[tuple[str, dict]] = []
        for name, rules in VENDORS.items():
            blk = rules.get("block")
            if not blk:
                continue
            for rule in (blk if isinstance(blk, list) else [blk]):
                pairs.append((name, rule))
        pairs.sort(key=lambda nr: (nr[1].get("priority", 100), nr[0]))
        _BLOCK_RULE_CACHE = pairs
    return _BLOCK_RULE_CACHE


_BLOCK_RULE_CACHE: list[tuple[str, dict]] | None = None


def verify_block(host: str, port: int, timeout: float,
                 headers: RH.RequestHeaders | None = None) -> dict | None:
    """OPT-IN active probe: send one benign attack-shaped query and check
    for a WAF block page.

    Passive fingerprinting cannot see WAFs that only reveal themselves when
    they block something (FortiWeb, F5 ASM…). This sends a single harmless
    query-string `<script>` marker (no exploit — nothing executes, the WAF
    just decides whether to answer with a block page) and matches the
    response against known block-page signatures. Off by default; enable
    with --verify.

    Returns a dict {vendor, title, status} or None when nothing matches.
    """
    return _verify_probe(host, port, timeout, headers)[0]


def _verify_probe(host: str, port: int, timeout: float,
                  headers: RH.RequestHeaders | None = None) -> tuple[dict | None, str, str, str]:
    """(named block page or None, status line, failure, Location) for the --verify
    request. The status is "" when no complete response head came back, and ``failure``
    then is the reason, a key of exposure.VERIFY_WHY. All as received."""
    req = (
        f"GET /?q=%3Cscript%3Everify%28%29%3B%3C%2Fscript%3E&z=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n"
        f"Host: {host_header(host, port)}\r\n"
        f"{RH.request_lines(headers, UA)}"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    sock = None
    failure = "no-connection"
    try:
        sock = _connect((host, port), timeout=timeout)
        ctx = _unverified_ctx()
        ctx.set_alpn_protocols(["http/1.1"])
        with ctx.wrap_socket(sock, server_hostname=host) as ts:
            sock = None  # ownership moved to ts
            failure = "closed"
            ts.settimeout(timeout)
            ts.sendall(req.encode())
            data = b""
            # Read until close / timeout — WAF block pages put <title> at
            # arbitrary offsets (FortiWeb's is near the END of a 39KB page),
            # so a header-stop read misses it.
            while len(data) < 65536:
                try:
                    chunk = ts.recv(4096)
                except socket.timeout:
                    failure = "timed-out"
                    break
                if not chunk:
                    break
                data += chunk
    except Exception as e:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        timed_out = failure == "closed" and isinstance(e, socket.timeout)
        return None, "", "timed-out" if timed_out else failure, ""

    parsed = parse_http_response(data)
    whole = b"\r\n\r\n" in data or b"\n\n" in data
    blk = match_block_page(
        parsed["title"], parsed["head_text"], parsed["body_text"], parsed["status"])
    if not whole:
        return blk, "", failure, ""
    return (blk, parsed["status"], "" if _status_code(parsed["status"]) else "no-http",
            (parsed.get("headers") or {}).get("location", ""))


# What a filter answers when it refuses a request. Servers and applications have
# everyday reasons for the other 4xx and 5xx codes: a rate limit, a login, strict
# parameter checking, a crash on odd input.
_FILTER_STATUS = frozenset({403, 406, 501})


def _status_code(status_line: str) -> int | None:
    m = re.match(r"HTTP/[0-9.]+ +([0-9]{3})(?= |$)", status_line or "")
    return int(m[1]) if m else None


def _accepted(http: dict | None) -> bool:
    """Did the ordinary request end in 2xx or 3xx?"""
    code = _status_code((http or {}).get("status") or "")
    return code is not None and 200 <= code < 400


def _same_place(host: str, port: int, a: str, b: str) -> bool:
    """Do two Location values send a visitor of this site to the same page?
    The query is left out: sites often copy the request's own into it."""
    from urllib.parse import urljoin, urlsplit

    def place(location: str):
        u = urlsplit(urljoin(f"https://{host_header(host, port)}/", location))
        return (u.scheme, wire_host(u.hostname or "").lower(),
                u.port or {"https": 443, "http": 80}.get(u.scheme), u.path or "/")
    try:
        return bool(a and b) and place(a) == place(b)
    except ValueError:
        return False


def verify_record(result: dict, http: dict | None, path: str, blk: dict | None,
                  probe_status: str, failure: str, location: str = "") -> dict:
    """What the --verify request showed, whatever that was. Pure.

    ``result`` already holds ``block`` or ``request_filter`` if there is one, ``http``
    is the ordinary response as received, and the rest is what _verify_probe() said."""
    code = _status_code(probe_status)

    def record(outcome: str, why: str = "") -> dict:
        out = {"outcome": outcome, "probe": probe_status if code else "", "why": why}
        return {k: v for k, v in out.items() if v}

    if blk and not blk.get("interception"):
        return record(BLOCK_PAGE)
    if result.get("request_filter"):
        return record(REQUEST_FILTER)
    if result.get("interception"):
        return record(INCONCLUSIVE, "own-side")
    if failure:
        return record(INCONCLUSIVE, failure)
    if 200 <= code < 300:
        return record(NOT_REFUSED)
    if code == 429:
        return record(INCONCLUSIVE, "rate-limited")
    # Anything else means something only beside an ordinary request for the same path.
    if path != "/" or not http:
        return record(INCONCLUSIVE, "nothing-to-compare")
    if result.get("error") or result.get("mtls") or not _accepted(http):
        return record(INCONCLUSIVE, "ordinary-refused")
    if 300 <= code < 400:
        # A filter may redirect to its block page, so being redirected as well is not
        # enough: it has to be to the same place.
        first = (http.get("redirects") or [""])[0]
        if not location:                # a 304, or a broken redirect
            return record(INCONCLUSIVE, "other-status")
        if _same_place(result.get("host") or "", result.get("port") or 443, first, location):
            return record(NOT_REFUSED)
        return record(INCONCLUSIVE, "redirected")
    if code in _FILTER_STATUS:          # and yet no finding: pin_caveat held it back
        return record(INCONCLUSIVE, "own-side")
    return record(INCONCLUSIVE, "other-status")


def request_filter(result: dict, http: dict | None, path: str, probe_status: str) -> dict | None:
    """What --verify shows when the attack-shaped request is refused but no block
    page names a product: that something probably filters requests. None when it shows less.

    One comparison cannot tell a WAF from an application, so this is silent unless
    both sides are clear. ``http`` is the ordinary response as received. Pure.
    """
    if path != "/":                     # the two requests must differ in the query only
        return None
    if (result.get("error") or result.get("mtls") or result.get("block")
            # the filter may be on our own side of the connection
            or result.get("interception") or result.get("pin_caveat")):
        return None
    if not _accepted(http) or _status_code(probe_status) not in _FILTER_STATUS:
        return None
    # After a redirect the final answer may be another page or host. What "/" itself
    # answered was the redirect, and that is acceptance too.
    return {"source": "verify",
            "ordinary": "redirect" if http.get("redirects") else http["status"],
            "probe": probe_status}


def ws_probe(host: str, port: int, path: str, timeout: float,
             headers: RH.RequestHeaders | None = None) -> dict:
    """WebSocket upgrade probe: ask the server to switch protocols.

    A WAF/CDN often treats the Upgrade request differently from a plain
    GET — it may block the upgrade (challenge page), proxy it through, or
    answer 101 from a different component than the one serving the GET.
    Reports the status line and the upgrade-relevant headers so consumers
    can see which identity answered the upgrade.
    """
    path = path or "/"
    key = "dGhlIHNhbXBsZSBub25jZQ=="  # RFC 6455 example key
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header(host, port)}\r\n"
        f"{RH.request_lines(headers, UA)}"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    out: dict = {"upgrade_supported": False, "error": None}
    sock = None
    try:
        sock = _connect((host, port), timeout=timeout)
        ctx = _unverified_ctx()
        ctx.set_alpn_protocols(["http/1.1"])
        with ctx.wrap_socket(sock, server_hostname=host) as ts:
            sock = None
            ts.settimeout(timeout)
            ts.sendall(req.encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = ts.recv(4096)
                if not chunk:
                    break
                data += chunk
        parsed = parse_http_response(data)
        out["status"] = parsed["status"]
        out["headers"] = parsed["headers"]
        out["upgrade_supported"] = parsed["status"].startswith("HTTP/1.1 101")
        if out["upgrade_supported"]:
            out["sec_websocket_accept"] = parsed["headers"].get("sec-websocket-accept")
    except Exception as e:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        out["error"] = f"ws probe failed: {e}"
    return out


def grpc_probe(host: str, port: int, timeout: float,
               headers: RH.RequestHeaders | None = None) -> dict:
    """gRPC health-check probe (best-effort, HTTP/1.1 framing).

    Real gRPC is HTTP/2, which this tool deliberately avoids (h2 frames
    would read as garbage on the http/1.1 GET path). Many gRPC gateways
    (Envoy, AWS App Runner, grpc-gateway) still answer an HTTP/1.1 request
    with a grpc-status header — if the endpoint is gRPC-only it usually
    rejects the plain-text framing with 400/426 and a grpc-message, which
    is itself a detection signal. The probe reports whatever came back.
    """
    # grpc.health.v1.Health/Check with an empty request = one 5-byte frame
    # (compression flag 0 + 4-byte length 0) inside an HTTP/1.1 POST.
    body = b"\x00\x00\x00\x00\x00"
    req = (
        f"POST /grpc.health.v1.Health/Check HTTP/1.1\r\n"
        f"Host: {host_header(host, port)}\r\n"
        f"{RH.request_lines(headers, UA)}"
        "Content-Type: application/grpc\r\n"
        "TE: trailers\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    )
    out: dict = {"grpc_supported": False, "error": None}
    sock = None
    try:
        sock = _connect((host, port), timeout=timeout)
        ctx = _unverified_ctx()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with ctx.wrap_socket(sock, server_hostname=host) as ts:
            sock = None
            ts.settimeout(timeout)
            ts.sendall(req.encode() + body)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = ts.recv(4096)
                if not chunk:
                    break
                data += chunk
        parsed = parse_http_response(data)
        out["status"] = parsed["status"]
        out["headers"] = parsed["headers"]
        grpc_status = parsed["headers"].get("grpc-status")
        if grpc_status is not None:
            out["grpc_supported"] = True
            out["grpc_status"] = grpc_status
            out["grpc_message"] = parsed["headers"].get("grpc-message")
        elif parsed["status"].startswith("HTTP/2 ") or (
                data and not parsed["status"].startswith("HTTP/")):
            # the server negotiated h2 and answered with binary HTTP/2
            # frames (not a text HTTP/1.x response) — that IS a gRPC-capable
            # signal; the ALPN observation flags the framing view
            out["grpc_supported"] = True
            out["note"] = "server answered over HTTP/2 (binary framing)"
    except Exception as e:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        out["error"] = f"grpc probe failed: {e}"
    return out


def _clean_block(blk: dict, clean) -> dict:
    """A block match whose remote text is filtered. The vendor name is ours."""
    return {**blk, "title": clean(blk["title"]), "status": clean(blk["status"], "status")}


def probe_one(hostport: str, path: str, timeout: float, do_http: bool,
              verify: bool = False, ws_path: str | None = None,
              grpc: bool = False, dns_failures: bool = False, headers=None) -> dict:
    """Probe one host. ``dns_failures`` keeps ``resolved.family_errors``, which
    only the origin check reads; the default result tree does not carry it.

    ``headers`` (a mapping or a list of pairs) are added to every HTTP request to
    say who is testing. Unusable ones raise ValueError before anything is sent.
    Everything is matched against the responses as received. Whatever goes into the
    result is filtered on its way in, so no exception can leave an echoed value."""
    headers = RH.from_python(headers)
    extra = {"headers": headers} if headers else {}
    clean = headers.clean if headers else (lambda value, key="": value)
    host, port = split_hostport(hostport)
    result: dict = {
        "host": host,
        "hostport": f"[{host}]:{port}" if ":" in host else f"{host}:{port}",
        "port": port,
        "resolved": None,
        "tls": None,
        "verdict": [],
        "error": None,
    }
    try:
        resolved = resolve(host, per_family=True) if dns_failures else resolve(host)
        if not dns_failures:
            resolved.pop("family_errors", None)
        result["resolved"] = resolved
        # fingerprint() reads these from the TOP level — mirror them up.
        result["cname"] = resolved.get("cname", [])
        result["ptr"] = resolved.get("ptr", [])
        result["ptr_by_ip"] = resolved.get("ptr_by_ip", {})
        result["ips"] = resolved.get("ips", [])
        if resolved.get("https"):
            result["https"] = resolved["https"]
        if not resolved["ips"]:
            result["error"] = "DNS did not resolve"
            result["error_class"] = resolved.get("dns_error") or "dns-error"
            result["dns_error_detail"] = resolved.get("dns_error_detail")
            result["attribution"] = attribute(result)
            result["exposure"] = _exposure_assess(result)
            return result
        tls = tls_probe(host, port, path, timeout, do_http, **extra)
        if not headers:
            result["tls"] = tls
        else:
            http = tls.get("http")
            if http:
                # final_host stays: no redirect with a value in it is followed
                # elsewhere, and a value may well name the target itself
                http = {k: v if k in ("final_host", "redirect_stopped") else clean(v, k) for k, v in http.items()
                        if k not in ("title", "head_text", "body_text")}
            result["tls"] = {**tls, "http": http}
            if http or verify or ws_path or grpc:
                result["request_headers"] = headers.names
        # HTTP-level failures (timeout, redirect loop, protocol errors)
        # surface as `status: ERROR: ...` inside the http layer. Promote
        # them to the per-host error contract so a failed GET is as visible
        # as a failed handshake. mTLS is exempt: there the alert IS the
        # finding (`mtls`), not an error.
        _http_status = (tls.get("http") or {}).get("status", "")
        if _http_status.startswith("ERROR") and "certificate required" not in _http_status.lower():
            result["error"] = clean(_http_status, "status")
            result["error_class"] = classify_error(_http_status)
        # A handshake that never ESTABLISHED (no tls_version) means the host
        # was never actually probed — connect refused, timed out, network
        # unreachable. Without this the host came back error=None with an
        # empty verdict, i.e. indistinguishable from a scanned host whose
        # edge matched no signature: a sweep read 13 unreachable hosts as
        # "unknown edge" (signature gaps) and still exited 0, contradicting
        # the documented exit-code contract ("connect refused" = exit 1).
        # Deliberately NOT an early return: DNS-level signals (CNAME, PTR,
        # netblock) were already collected and still fingerprint fine, so a
        # host can legitimately report BOTH an error and a DNS-based verdict.
        # mTLS is unaffected — there the handshake completes (tls_version is
        # set) and the certificate-required alert lands on the GET instead.
        if tls.get("tls_error") and not tls.get("tls_version"):
            result["error"] = tls["tls_error"]
            result["error_class"] = classify_error(tls["tls_error"])
        # The GET follows redirects (apex -> www), but DNS / cert / netblock
        # evidence was collected for the ORIGINAL host. When they differ the
        # verdict mixes two hosts; say so rather than let it read as one.
        _final = ((tls.get("http") or {}).get("final_host") or "").lower()
        if _final and not _same_host(_final, host):
            result["evidence_split"] = {"dns_tls_host": host, "http_host": _final}
        # ALPN observation: the TLS handshake advertises h2+http/1.1 but the
        # GET is sent over a separate http/1.1-only connection (h2 frames
        # would read as garbage). Report the negotiated ALPN distinctly and
        # flag when the edge chose h2 — its HTTP/2 behavior (headers,
        # challenge pages) is NOT what the fingerprint saw, so consumers know
        # the header view is the http/1.1 view.
        negotiated = tls.get("alpn")
        result["alpn_negotiated"] = negotiated
        if do_http and negotiated == "h2":
            result["http2_negotiated"] = True
            result["note"] = ("edge negotiated HTTP/2 but the GET used "
                              "HTTP/1.1 — header view may differ under h2")
        # fold cert-level fields up for convenience (and for fingerprint())
        cert = tls.get("cert")
        if cert:
            result["cert"] = cert
            for k in ("issuer_org", "subject_org", "sha256", "spki_sha256", "san"):
                if k in cert:
                    result[k] = cert[k]
            result["chain_verified"] = tls.get("chain_verified")
            # passive TLS-hygiene read (expired / expiring / ok), orthogonal to
            # attribution and exposure; stored only when a cert was parsed.
            _ch = _cert_health(cert)
            if _ch:
                result["cert_health"] = _ch
            _cw = _cert_weak_crypto(cert)
            if _cw:
                result["cert_weak"] = _cw
            # does the presented cert actually cover the scanned host? A miss is
            # a real finding: a default/fallback backend, a misconfigured edge,
            # or an origin's own cert leaking. Only set when decidable.
            if cert_covers_host(host, cert) is False:
                result["cert_mismatch"] = {
                    "host": host, "presented_for": _cert_names(cert)[:8]}
        result["mtls"] = tls.get("mtls", False)
        result["verdict"] = (fingerprint({**result, "tls": tls}, clean) if headers
                             else fingerprint(result))
        # The edge may have answered the NORMAL request with its own block
        # page (403 + a WAF page, e.g. reputation/geo blocking of the client
        # rather than of the request shape). That page names the vendor, so
        # match it here instead of requiring --verify. The passive/active
        # split is preserved via `source` — a consumer must still be able to
        # tell a page we were handed from one an active probe provoked.
        http_layer = tls.get("http") or {}
        # transient: matching material must not reach --json (a 64KB body per
        # host would bloat the tree and put page content in the output)
        title = http_layer.pop("title", "")
        head_text = http_layer.pop("head_text", "")
        body_text = http_layer.pop("body_text", "")
        # ONLY on a refusal status. match_block_page() was written for the
        # --verify response, where a block is already presumed, so several of
        # its rules are not status-safe on their own: the Imperva rule keys on
        # the `incap_ses` cookie, which Imperva sets on EVERY response, so
        # calling it on a 200 reported healthy Imperva-fronted hosts as
        # serving a block page. The gate matches the body-read gate above, so
        # the matcher only ever sees a response that actually refused us.
        if status_is_blocking(http_layer.get("status", "")):
            passive_blk = match_block_page(title, head_text, body_text,
                                           http_layer.get("status", ""))
            if passive_blk:
                passive_blk = _clean_block(passive_blk, clean)
                passive_blk["confidence"] = 95
                passive_blk["source"] = "passive"
                if result.get("evidence_split"):
                    passive_blk["host"] = result["evidence_split"]["http_host"]
                # An interception page is NOT the target's WAF — keep it out
                # of `block` so --csv/--sarif never report it as a finding
                # about the host.
                if not passive_blk.get("interception"):
                    result["block"] = passive_blk
                else:
                    result["_intercept_page"] = passive_blk
        intercept = detect_interception(cert or {}, result.pop("_intercept_page", None))
        if intercept:
            result["interception"] = intercept
        elif cert:
            # Generic interception tell the fixed vendor list misses: a chain that
            # verified locally but whose issuer is not a public CA. A soft caveat
            # on the pin (does not suppress the vendor verdict), so an unlisted
            # corporate/container gateway no longer yields a silently-wrong pin.
            _pw = pin_trust_warning(cert, result.get("chain_verified"))
            if _pw:
                result["pin_caveat"] = _pw
        if verify:
            blk, probe_status, failure, location = _verify_probe(host, port, timeout, **extra)
            if blk:
                blk = _clean_block(blk, clean)
                # A block page is the edge's OWN WAF page — the strongest
                # possible signal, so it carries high confidence (it comes
                # from verify_block/match_block_page, not fingerprint()).
                blk["confidence"] = 95
                blk["source"] = "verify"   # provoked, not handed to us
                # Same rule as the passive path: a page from a box on OUR
                # path is not a finding about the host. Provoking it with
                # --verify does not make it the target's WAF — an egress
                # filter answers the attack-shaped query too.
                if blk.get("interception"):
                    result["interception"] = detect_interception(cert or {}, blk)
                else:
                    result["block"] = blk
            found = request_filter(result, tls.get("http"), path, probe_status)
            if found:
                # only the status lines are remote text, "verify" and "redirect" are ours
                result["request_filter"] = {
                    k: clean(v, "status")[:120] if v.startswith("HTTP/") else v
                    for k, v in found.items()}
            seen = verify_record(result, tls.get("http"), path, blk, probe_status, failure,
                                 location)
            if "probe" in seen:
                seen["probe"] = clean(seen["probe"], "status")[:120]
            result["verify"] = seen
        if ws_path:
            result["ws"] = clean(ws_probe(host, port, ws_path, timeout, **extra))
        if grpc:
            result["grpc"] = clean(grpc_probe(host, port, timeout, **extra))
    except Exception as e:
        result["error"] = f"probe failed: {clean(str(e))}"
        result["error_class"] = classify_error(str(e))
    # Interpretation layer, last: what the collected evidence adds up to
    # (state, primary candidate, alternatives). Additive — `verdict` keeps
    # its exact shape, so existing --json/--csv/--sarif consumers are
    # unaffected. Runs even on the failure path so an errored host still
    # reports whatever independent evidence survived. Guarded so a bug in the
    # interpretation of ONE host (an unexpected signature/result shape) cannot
    # raise out of probe_one and abort the whole concurrent sweep — "never raise
    # on a probe" extends to the interpretation layer, not just the I/O.
    try:
        result["attribution"] = attribute(result)
    except Exception as e:
        result["attribution"] = {}
        result.setdefault("error", f"attribution failed: {clean(str(e))}")
        result.setdefault("error_class", "other")
    try:
        result["exposure"] = _exposure_assess(result)
    except Exception as e:
        result["exposure"] = {}
        result.setdefault("error", f"exposure failed: {clean(str(e))}")
        result.setdefault("error_class", "other")
    return result
