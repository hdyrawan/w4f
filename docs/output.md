# Output reference

The report goes to stdout. Progress and file paths go to stderr. Use `--quiet`
to turn off console output when writing files.

| Option | Format |
|---|---|
| `--json FILE` | everything collected for each host |
| `--csv FILE` | one row per host with the top match |
| `--md FILE` | summary table and a section per host |
| `--sarif FILE` | SARIF 2.1.0, for code scanning dashboards |

Files are sorted by host so that two runs can be compared with `diff`. Console
order is set by `--sort`: `risk` (default), `host` or `edge`.

## JSON

The file is an array with one object per host. `fingerprint_host()` returns the
same object. This example is shortened:

```json
{
  "host": "www.example.com",
  "hostport": "www.example.com:443",
  "port": 443,
  "resolved": {
    "cname": ["www.example.com.cdn.cloudflare.net"],
    "ips": ["104.18.0.10"],
    "ptr": []
  },
  "tls": {
    "tls_version": "TLSv1.3",
    "alpn": "h2",
    "mtls": false,
    "chain_verified": true,
    "cert": {"issuer_org": "Cloudflare, Inc.", "spki_sha256": "..."},
    "http": {
      "status": "HTTP/1.1 200 OK",
      "headers": {"server": "cloudflare"},
      "set-cookie-list": [],
      "redirects": [],
      "final_host": "www.example.com"
    }
  },
  "verdict": [
    {
      "vendor": "cloudflare",
      "confidence": 82,
      "categories": ["netblock", "cert", "cname", "headers"],
      "evidence": ["header server: cloudflare", "..."]
    }
  ],
  "attribution": {
    "state": "ATTRIBUTED",
    "vendor": "cloudflare",
    "score": 82,
    "confidence": "HIGH",
    "basis": ["netblock", "cert", "cname", "headers"],
    "role": "edge",
    "alternatives": [],
    "layers": [],
    "related": []
  },
  "error": null
}
```

- `verdict` lists every match, highest score first.
- `attribution` is the conclusion drawn from those matches. Most scripts should
  use this. See the [attribution model](attribution-model.md).
- `attribution.role` is `edge`, or `origin` when only a web server or host was
  recognised. Check it before treating `vendor` as a CDN or WAF.

These keys appear only when they apply, so read them with `.get()` in Python:

| Key | Present when |
|---|---|
| `error_class` | the host had an error |
| `request_headers` | [`--header`](#request-headers---header) was used and an HTTP request was made: the names of the headers, not their values |
| `block` | a block page was recognised. `source` is `passive`, or `verify` if `--verify` provoked it. `host` is set when a redirect led to the host that sent it |
| `verify` | `--verify` was sent. `outcome` is what it showed, `probe` the status line, `why` the reason if that is unclear. See [what `--verify` can say](#what---verify-can-say) |
| `request_filter` | `--verify` was refused without naming a product, while an ordinary request was accepted. See [what `--verify` can say](#what---verify-can-say) |
| `interception` | a TLS inspection device on the scanner's network answered |
| `pin_caveat` | the certificate was not issued by a public CA, so the SPKI pin may be a gateway's rather than the host's |
| `evidence_split` | a redirect led to another host, so the DNS and HTTP evidence describe different hosts |
| `tls.http2` | the host negotiated HTTP/2 **and** flushed its SETTINGS preface unprompted, so it was read. Carries `settings` (the named parameters), `frame_order` (the preface's frame-type sequence), `window_update` (the connection-level increment, when sent), and a compact `fingerprint` string `<settings>\|<window_update>\|<frames>` in the server's own order. A strictly passive observation — read-only, no bytes are sent on the h2 connection — so it is present only for servers that send their preface proactively (Cloudflare/nginx-class); a stack that waits for the client's h2 preface first (some Fastly/GitHub-class edges) yields no `http2` and that is expected, not an error. Not (yet) used for attribution |

### Stable fields (the contract CI relies on)

A pipeline — the [GitHub Action](../README.md#continuous-integration), a SARIF
consumer, or `--fail-on` — can depend on these fields being present on every
record (including errored hosts) and drawn from a fixed set. They are guarded by
a test so a refactor can't silently change them:

| Field | Always present | Domain |
|---|---|---|
| `host`, `hostport`, `port` | yes | string / string / int |
| `error` | yes | string, or `null` |
| `attribution.state` | yes | `ATTRIBUTED`, `AMBIGUOUS`, `UNKNOWN`, `INTERCEPTED`, `ERROR` |
| `attribution.vendor` | yes | string, or `null` |
| `attribution.score` / `.role` / `.basis` | yes | int / `edge`\|`origin`\|… / list |
| `exposure.exposure` | yes | `PROTECTED`, `ORIGIN_EXPOSED`, `EDGE_UNVERIFIED`, `DIRECT`, `UNKNOWN` |
| `cert_health` | when a certificate was read | `expired`, `expiring`, `ok` (absent → treat as `null`) |

Everything else is additive — new keys may appear in a later version, so parse
defensively (`.get()`) and don't assume the set is closed. `cert_health` is the
one field above that can be absent (a host whose TLS never completed has no
certificate to assess); every `--fail-on` cert check treats absent as "no
finding". `exposure.origin_checks` exists only after a
[`--check-origin`](#origin-check---check-origin) run.

A machine-readable **JSON Schema** for this output ships at
[`docs/w4f.schema.json`](w4f.schema.json) (draft 2020-12). It is deliberately
permissive — it pins exactly the stable fields above (with the `attribution.state`,
`exposure.exposure` and `cert_health` enums) and leaves everything else open — so
a pipeline can validate w4f's output without breaking when a later version adds a
field:

```bash
w4f --target-file hosts.txt --json out.json
python -c "import json,jsonschema; jsonschema.validate(json.load(open('out.json')), json.load(open('w4f.schema.json')))"
```

## Certificate coverage

`cert_mismatch` is set when the presented TLS certificate does not vouch for the
scanned hostname (checked with RFC 6125 wildcard rules against the cert's SANs,
or its subject CN when it has no SAN). A miss is a real finding — a
default/fallback backend, a misconfigured edge, or an origin's own certificate
leaking. It is only set when decidable (not for an IP-literal host, and not when
the cert carries no names). An affected host raises a `w4f/cert-mismatch` SARIF
finding.

```json
"cert_mismatch": {"host": "www.example.com", "presented_for": ["default.example.net", "*.example.net"]}
```

## Certificate health

`cert_health` is a passive read of the presented certificate's remaining
validity, set whenever a certificate was parsed: `"expired"` once its
`not_after` has passed, `"expiring"` within the soon-window of it (a cert this
close that has not already renewed is a failing renewal), or `"ok"`. The
soon-window is the tighter of 14 days or 20% of the certificate's own lifetime,
so a healthy short-lived cert (Let's Encrypt's 6-day profile, the
CA/Browser-Forum move toward ~47-day maximum validity) — observed mid-life with
few days left by design — is not flagged, while normal/long certs keep the
14-day floor. It derives only from the certificate already parsed from the
single handshake and sends nothing.

It is an **observation about the host's own TLS hygiene**, orthogonal to edge
attribution and to the `exposure` verdict: an expired certificate neither names
an edge nor exposes an origin, and it never changes a verdict. An `expired` host
raises a `w4f/cert-expired` SARIF finding (warning) and `expiring` a
`w4f/cert-expiring` finding (note); both show in the console block, the NOTES
column, `--md` and `--csv`.

```json
"cert_health": "expired"
```

`cert_weak` is the sibling finding: a list of weak-cryptography reasons, set
only when the certificate uses a deprecated signature hash (SHA-1, MD5/MD4/MD2)
or an undersized key (RSA/DSA below 2048 bits, EC below 256 — NIST SP 800-131A /
CA-Browser Forum baselines). Matching is conservative: SHA-256/384/512 never
collide with the SHA-1 token, EdDSA keys are never judged on size, and an
unnamed signature OID or an unknown key type is left unflagged. Like
`cert_health` it is a passive hygiene observation, orthogonal to attribution and
exposure; an affected host raises a `w4f/cert-weak-crypto` SARIF finding.

```json
"cert_weak": ["deprecated signature (SHA1)", "undersized RSA key (1024-bit)"]
```

## Errors

`error` is a readable message and `error_class` is a stable value for scripts.
Evidence collected before the failure is kept, so a host that times out can still
be attributed from its DNS records.

| `error_class` | Meaning |
|---|---|
| `dns-nxdomain` | the name doesn't exist |
| `dns-noanswer` | the name exists but has no address |
| `dns-timeout`, `dns-nonameserver`, `dns-error` | the lookup failed |
| `conn-refused`, `tcp-timeout`, `network-unreachable`, `connect` | the connection failed |
| `tls-timeout`, `tls-handshake`, `cert`, `tls` | the TLS handshake failed |
| `http-timeout`, `http-protocol`, `upstream`, `http` | the request failed |
| `redirect` | redirect loop, too many redirects, or a redirect to an internal address |
| `other` | anything else |

A server that asks for a client certificate is reported as `mtls`, not as an
error.

## Exposure

`exposure` says whether the detected edge is actually in the path, derived only
from what the passive scan already collected (resolved IP vs the vendor's
published ranges, reverse DNS, and the certificate's SANs). It never sends
anything extra unless [`--check-origin`](#origin-check---check-origin) is set.

```json
"exposure": {
  "exposure": "ORIGIN_EXPOSED",
  "edge": "cloudflare",
  "reason": "cloudflare is claimed only by a label any server can send, but the address is a raw origin — the edge may be bypassable",
  "inconsistent": true,
  "protected_siblings": ["www.example.com"]
}
```

| State | Meaning |
|---|---|
| `PROTECTED` | a resolved IP is inside the detected edge's published range, **or** the edge returned its own block page (passive and not from a redirect to another host, or provoked by `--verify`) — a `confirmed_by` field records which |
| `ORIGIN_EXPOSED` | the edge is claimed only by a fixed label such as `server: cloudflare`, or by a certificate that does not cover the host, **and** the address is a raw origin — the CDN/WAF may be bypassable. With `--check-origin`, also a host whose site was fetched around its edge (`confirmed_by` is `direct-check`) |
| `EDGE_UNVERIFIED` | there is evidence of an edge, but the IP can't be confirmed as the edge's (the vendor publishes no ranges, the header contradicts them, the CDN handled the request but something else, such as a cloud load balancer, answers at the address, or the evidence is too weak to pick a vendor). Also a host where `--verify` showed [an unnamed filter](#what---verify-can-say) and nothing else. An honest unknown, not an accusation |
| `DIRECT` | no CDN or WAF was recognised. A silent one can't be ruled out. `reason` says whether `--verify` looked for one, and what it saw |
| `UNKNOWN` | not enough to say (no address, an error, or interception) |

### What `--verify` can say

`--verify` sends one attack-shaped request for `/`. `verify` records the
outcome, and is present whenever `--verify` was tried:

1. **`block-page`: the answer is a block page that names a product.** It is recorded in `block`, and
   the exposure can become `PROTECTED`.
2. **`request-filter`: the answer is a refusal that names nobody.** If an ordinary request for `/` was
   accepted, w4f records `request_filter`: something probably filters requests. Web servers with
   ModSecurity and the OWASP Core Rule Set answer like this, with the server's own 403
   page. Nothing in that answer shows which product refused, so w4f names none.
3. **`not-refused`: the answer is 2xx**, or a redirect to the same place
   as an ordinary request for `/`, leaving the query aside. That does not mean there is no WAF.
4. **`inconclusive`: w4f could not tell.** `why` gives the reason.

```json
"verify": {"outcome": "request-filter", "probe": "HTTP/1.1 403 Forbidden"},
"request_filter": {"source": "verify", "ordinary": "HTTP/1.1 200 OK", "probe": "HTTP/1.1 403 Forbidden"}
```

`ordinary` is `"redirect"` when `/` answered with a redirect. `probe` is missing when no
complete answer came back.

| `why` | Meaning |
|---|---|
| `rate-limited` | the answer was 429 |
| `timed-out`, `closed` | no complete answer in time, or the connection was closed or reset first. Also a response header over 64 KB |
| `no-connection` | the connection or the TLS handshake failed |
| `no-http` | the answer had no HTTP status |
| `other-status` | a status such as 400, 404 or 500, which has other everyday causes |
| `redirected` | the request was redirected, and an ordinary request for `/` was not, or went elsewhere |
| `ordinary-refused` | an ordinary request for `/` was refused or failed too, or a client certificate was demanded |
| `nothing-to-compare` | the status needs comparing with an ordinary request for `/`, and there was none (`--path`, `--no-http`) |
| `own-side` | something on your own network may have answered (`interception` or `pin_caveat`) |

**What it cannot see.** A WAF can also refuse by closing the connection, by not answering,
by redirecting to a block page (even where `/` itself redirects elsewhere), or with a block page sent as 200. w4f reports the first
three as `inconclusive` and the last as `not-refused`, unless the page names a known
product. Broken networks and ordinary applications do all of these, so none of them counts
as a filter.

One comparison can't tell a WAF from an application that rejects odd input. So w4f
reports a filter only when both answers are clear:

| The `--verify` answer | Result | Why |
|---|---|---|
| 403, 406 or 501 | counts | the codes filters use to refuse. Older ModSecurity set-ups use 406 and 501 |
| 401 | silent | asks for a login |
| 400, 404, 405, 422 | silent | applications and servers give these for odd input |
| 429 | silent | a rate limit counts requests, whatever they contain |
| other 4xx and 5xx | silent | more often a fault or a busy server |
| 2xx or 3xx | silent | it was accepted |
| a reset, a timeout, or no clear answer | silent | a network fault looks the same |

| The ordinary request | Result | Why |
|---|---|---|
| `/` ends in 2xx or 3xx | counts | it was accepted |
| `/` redirects, also to another host, and that ends in 2xx or 3xx | counts | the scanned host accepted the request by answering with the redirect |
| refused, failed, or a client certificate was demanded | silent | there is no accepted request to compare with |
| `--path` is not `/`, or `--no-http` | silent | the two requests would differ in more than the query |

It is also silent if something on your own network may be filtering (`interception` or
`pin_caveat`).

**What it means.** Something probably filters requests: in front of the host, on it, or the
application itself. It is not identified. One refused request does not show how well
it filters, or that other attacks are stopped. A server that refuses you for another
reason at that moment, such as your address, looks the same.

**What it changes.** `DIRECT` becomes `EDGE_UNVERIFIED`, with an empty `edge`, because
protection was seen but not where it is. Every other state stays as it was. It is not
treated as a known edge: `--origins` looks for no way around it, and an origin that
`--check-origin` finds serving the site does not make the host `ORIGIN_EXPOSED`. That
origin is still reported, and `--fail-on origin-confirmed` still fires. As with
`DIRECT`, a host with a protected sibling is marked `inconsistent`, and `--baseline`
counts losing a known edge as a regression.

| Output | What it shows |
|---|---|
| console | the flag `REQUEST-FILTER` and a `FILTER` line. For `not-refused` and `inconclusive`, a `VERIFY` line |
| `--md`, `--html` | the comparison and what it means, or the outcome |
| `--csv` | the last column, `request_filter`, for example `200->403`. The other outcomes are not in the CSV |
| `--sarif` | `w4f/request-filter`, level note. The outcome is in the properties, and in the message of `w4f/unknown-edge` |
| `--metrics` | `w4f_request_filter`, only when a host has the finding. `w4f_verify` counts hosts by outcome |
| `--fail-on` | no condition of its own, and `block` does not fire |

**With `--baseline`, use the same options for both runs.** A filter that is gone
(`EDGE_UNVERIFIED` to `DIRECT`) is a regression and exits 3. A run without `--verify`,
or one where the request met a rate limit, looks the same and also exits 3. Named block
pages behave like this too.

`inconsistent` is set when a sibling under the same registrable domain is
`PROTECTED` while this host is `ORIGIN_EXPOSED` or `DIRECT`, or only an unnamed `--verify` filter
keeps it from `DIRECT`; `protected_siblings` names a few of them.

`origin_candidates` records raw-origin IPs that bypass the edge, from two
sources. **Always** (no flag needed), if a host's own A-record holds a real edge
IP *and* another IP outside every known edge range whose reverse DNS is a raw
hosting origin — the classic "origin left in DNS next to the CDN" — that IP is
recorded with `"via": "rrset"`. **With `--origins`**, w4f additionally resolves
the certificate's SAN siblings that share the target's registrable domain (DNS
only — the siblings are never fetched unless `--check-origin` is set) and
records any that resolve to a raw
origin outside every edge range:

```json
"origin_candidates": [
  {"name": "www.example.com", "ips": ["203.0.113.50"], "via": "rrset",
   "why": "a raw-origin IP shares this name's A-record with the edge, outside every edge range — reachable directly, bypassing it"},
  {"name": "api.example.com", "ips": ["203.0.113.9"],
   "why": "SAN sibling resolves outside any known edge range and its reverse DNS is a raw hosting origin"}
]
```

Hosts where no edge was recognised are skipped. So is a sibling that only shares the
host's own address, unless that address sits beside one of the edge's.

Both require the same two-part evidence — outside every edge range **and** a raw
hosting PTR — so a CDN's own BYOIP address (outside the published list but with no
hosting PTR) is never accused. This is a lead to verify, not a confirmed origin. A
`PROTECTED` host can carry candidates — that is the headline case (the host is
behind the WAF, but its A-record or a sibling leaks the origin). An
`origin_candidates` host also raises a
`w4f/origin-candidate` SARIF finding. In `--csv` the state and the flag are the `exposure` and
`inconsistent` columns; in `--sarif` an `ORIGIN_EXPOSED` host also raises a
`w4f/origin-exposed` finding.

## Origin check (`--check-origin`)

If you pay for a CDN or WAF, your origin server should not answer the public
directly. Anyone who finds its address could otherwise skip the protection.
`--check-origin` tests that: it asks each origin for your site directly and
compares the answer with the one that comes through the edge.

It is off by default and **it contacts your origins**. Use it only on systems you
are authorised to test.

```bash
w4f --target www.example.com --check-origin \
    --known-origin www.example.com=203.0.113.50 \
    --known-origin www.example.com=203.0.113.51
```

```console
www.example.com:443  ORIGIN-EXPOSED
  cloudflare                    MEDIUM 37
  net + http   (cloud)
  EXPOSURE ORIGIN EXPOSED — 203.0.113.50:443 served this site directly, bypassing cloudflare
  CHECKED 203.0.113.50:443  serves-site  declared
          served this site directly, bypassing cloudflare
          body identical to the edge response
          203.0.113.51:443  refused      declared
          refused from this vantage: it demands a client certificate (basis: client-certificate)
          client certificate required
```

### Naming your origins

| Option | Use |
|---|---|
| `--known-origin HOST[:PORT]=ADDR[:PORT]` | one origin of one target. Repeatable |
| `--known-origins FILE` | one `HOST[:PORT] ADDR[:PORT]` per line; `#` starts a comment. Keeps addresses off the command line and out of CI logs |

- `ADDR` is an IP address or a hostname, such as a load balancer's. Put IPv6 in
  brackets when you give a port: `[2001:db8::5]:8443`.
- `HOST` must be one of the targets. Its port defaults to 443, and the origin's
  port defaults to the target's.
- Only the port you declare is tested, and only over TLS. See
  [the limits](#limits) if your origin also answers plain HTTP.
- A host can have up to 16 declared origins.

Without any declared origin, w4f still checks suspect addresses from the
target's own DNS: an address in the A/AAAA records that lies outside every known
edge range while another one is inside the edge's range, and, with `--origins`,
the raw origins found behind certificate siblings.

A wrong or missing option is reported in one line with exit code 2, before
anything is sent. Errors about the file give a line number and the problem, never
the content.

### What is sent

- One GET for `--path` through the edge, as the reference, and one to each
  address checked. Each carries the target's own server name and `Host` header.
  Redirects are not followed. An origin that is itself the address used for the
  reference is not asked twice.
- A second TLS connection when a certificate does not verify, and one more
  connection attempt when the first times out. Neither adds a GET.
- A TLS handshake, without a request, to an address nobody owns: `192.0.2.1` for
  IPv4 origins, `2001:db8::1` for IPv6 ones. If something answers, a proxy on your
  side is ignoring the destination address, so `serves-site` and `refused` become
  `unproven`. It is sent only when a result depends on it, at most once for each
  combination of host, origin port and IP version. Usually nothing answers, so
  each one can take up to `--timeout`.
- DNS lookups for declared hostnames, and reverse lookups.

An address inside the detected edge's own range is not contacted. Neither are
internal addresses, unless every address of the target is internal and you
declared the origin yourself. At most 4 addresses are contacted for each declared
hostname, and 4 discovered ones per host; the rest are recorded as `skipped`.

### States

| State | Meaning |
|---|---|
| `serves-site` | the address served this site directly |
| `refused` | it was reached, and turned away a request that the edge accepts |
| `unreachable` | the TCP connection was refused or timed out |
| `edge` | the address belongs to the edge, or the edge answered there, so nothing was bypassed |
| `unproven` | the evidence does not settle it; `reason` says why |
| `skipped` | not contacted; `reason` says why |

`refused` and `unreachable` describe what w4f saw **from where it ran**. They do
not prove that the origin turns everyone away.

`serves-site` needs both matching content and something that ties the address to
your site: your declaration, the host's own DNS record, or its certificate.
Matching content means the same page, at least 90% shared text, or the same
redirect. A page under 1 KB could be a web server's stock page, so it counts only
with a certificate for the site. A redirect counts only with your declaration or a
certificate. If you get `unproven`, point `--path` at a
larger page that rarely changes.

`refused` and `unreachable` need a working response through the edge to compare
with. If the edge itself answers with an error or a refusal, the result is
`unproven`. A timeout also needs that response to have come over the same IP
version as the origin, and native IPv6 and NAT64 count as different; otherwise
your own network may be what dropped it.

#### If the edge blocks the scanner

This is the most likely cause of `unproven`. Many edges block or challenge
automated requests, and then there is nothing to compare the origin with.
`origin_reference.problem` says so. Either:

- allow the runner **at the edge**, with a rule that skips the block or challenge
  for its address; or
- choose a `--path` that the edge serves without a challenge.

Do not add the runner to the **origin's** allowlist. That opens the very door you
are testing, and the origin then reads `serves-site`.

`refusal_basis` says how the address refused:

| Value | The address |
|---|---|
| `client-certificate` | demanded a client certificate |
| `sni-rejected` | rejected the server name during the TLS handshake |
| `connection-closed` | completed TLS, then closed without answering |
| `http-status` | answered 401, 403 or 421 |

### JSON fields

`exposure` gains these fields. None of them contains a response body.

| Field | Meaning |
|---|---|
| `origin_checks` | one entry per address, and at least one per declared origin. Absent when there was nothing to check |
| `origin_reference` | `address` and `status` of the response through the edge, plus `problem` when it could not be used |
| `confirmed_by` | `direct-check` when a `serves-site` result set or confirmed `ORIGIN_EXPOSED` |
| `passive_exposure` | the state before the check. Present only with `confirmed_by: direct-check` |

```json
"origin_checks": [
  {"address": "203.0.113.50", "port": 443, "source": "declared",
   "declared_as": "203.0.113.50", "state": "serves-site",
   "reason": "served this site directly, bypassing cloudflare",
   "evidence": ["body identical to the edge response"],
   "status": "HTTP/1.1 200 OK", "identity": ["declared"],
   "content": {"match": "exact", "ratio": 1.0}},
  {"address": "203.0.113.51", "port": 443, "source": "declared",
   "declared_as": "203.0.113.51", "state": "refused",
   "reason": "refused from this vantage: it demands a client certificate",
   "evidence": ["client certificate required"],
   "refusal_basis": "client-certificate"}
]
```

- `source` is `declared`, `rrset` or `rrset-unconfirmed` (the host's own DNS
  record, with or without other signs of an origin), or `san` (a certificate
  sibling, whose name is in `name`).
- `address` is `null` when no address is known: a declared hostname did not
  resolve, or was not looked up because the host itself could not be scanned. It
  is also `null` in an extra entry, marked `skipped`, added when the IPv4 or the
  IPv6 lookup of a name failed, so that an address may be missing. For a declared
  name that entry makes `origin-unlocked` fire; for the target's own name it does
  not. A name that simply has no IPv6 address gets no such entry.
  The failed lookup of the target's own name is also in the host's
  `resolved.family_errors`, for example `{"AAAA": "dns-timeout"}`.
- `identity` lists what ties the address to the site: `declared`, `own-address`,
  `cert-verified`, `same-leaf`.

`serves-site` changes `PROTECTED` or `EDGE_UNVERIFIED` to `ORIGIN_EXPOSED`. A
`DIRECT` or `UNKNOWN` host keeps its state, since it has no known edge to bypass.
So does a host whose only sign of an edge came from the site it redirects to.
No other result changes the exposure, and a failed check never sets `error`.

### In the other outputs

| Output | What it shows |
|---|---|
| console, `--md`, `--html` | every address with its state, reason and evidence |
| `--csv` | the last column, `origin_check`, holds the host's worst state. Worst first: `serves-site`, `unproven`, `edge`, `skipped`, `unreachable`, `refused` |
| `--metrics` | `w4f_origin_checks{state="..."}`, only when an address was considered |
| `--sarif` | `w4f/origin-confirmed` (error) for `serves-site`; `w4f/origin-unproven` (note) for declared origins that are `unproven`, `edge` or `skipped` |

A host with `w4f/origin-confirmed` does not also get `w4f/origin-exposed`.

### Gates

Two `--fail-on` conditions need `--check-origin`:

| Condition | Fires when |
|---|---|
| `origin-confirmed` | any address is `serves-site` |
| `origin-unlocked` | any **declared** origin is not `refused` or `unreachable` |

`origin-unlocked` is strict on purpose. It also fires when the host could not be
scanned, a declared name did not resolve or only half of its lookup succeeded, or
a result is missing. Naming either
condition without `--check-origin`, or `origin-unlocked` without a declared
origin, exits 2. `any` includes both when the check runs, and keeps working
without it.

`origin-exposed` is unchanged: it still fires on an `origin_candidates` lead, even
if that address refused.

### With `--baseline`

- An address that newly reads `serves-site` is a regression (exit 3), even on a
  host that was already exposed.
- An address that was `refused` or `unreachable` and now is neither, or is
  missing, is a change. So is one that stops being `serves-site`. Neither affects
  the exit code.
- An exposure proved by a direct check counts as `improved` only if every address
  that served the site is now `refused` or `unreachable`.

So if the baseline was made with `--check-origin` and the new run was not, each
address that had been `serves-site`, `refused` or `unreachable` is listed as `not
checked`, and a proved exposure goes back to its passive state without being
called an improvement. The exit code stays 0. Use the same options for both runs.

```console
www.example.com:443
  change     exposure: ORIGIN_EXPOSED → PROTECTED
  change     origin_check: 203.0.113.50:443 serves-site → not checked
  change     origin_check: 203.0.113.51:443 refused → not checked  (from this vantage)
```

### Limits

[How this check is tested](accuracy.md#how---check-origin-is-tested) says which
servers and refusals have been tried.

**An open origin can look closed:**

- An allowlist that admits all of a CDN's address ranges keeps w4f out but lets in
  that CDN's other customers, who may still reach your origin through it. This
  reads `unreachable` or `refused`.
- Only the declared port is tested, and only over TLS. An origin that serves the
  site over plain HTTP on port 80, with 443 closed, reads `unreachable`. Check
  that port yourself, for example with
  `curl -H 'Host: www.example.com' http://203.0.113.50/`.
- Only `--path` is tested, and only the addresses a declared name has at that
  moment. Another path, or an address the name returns later, may behave
  differently.
- If your runner's network silently drops ports other than 443, an open origin on
  such a port times out and reads `unreachable`. Check that the runner can reach
  that port elsewhere first.
- If the edge answers from its cache while the origin is down, the origin reads
  `unreachable`. It may be open again once it is back.
- `refused` with the basis `http-status` is weaker evidence than
  `client-certificate`. A 403 may depend on your address, the path or a header,
  and someone else may not get it.

**A closed origin can look open:** run from an address on the origin's allowlist,
the check is let in and reads `serves-site`. Run it from outside.

**The result may stay `unproven`:**

- "No route to host" and "network unreachable" read `unproven`, because a missing
  route on the runner looks the same. Some firewalls reject connections this way.
- A server using TLS 1.2 often reports a missing client certificate as a general
  handshake failure, which does not say why it refused.
- An [edge that blocks or challenges the scanner](#if-the-edge-blocks-the-scanner),
  a page that changes on every request, or one with little text leaves nothing to
  compare.
- An IPv6 origin that times out reads `unproven` if the edge was reached over
  IPv4, because a runner without working IPv6 looks the same. Check IPv6 origins
  in a run of their own: w4f then also uses an IPv6 address of the edge, if the
  site has one.
- If the site's DNS already points at the declared origin, there is no edge path
  to compare it with.
- A declared hostname with more than 4 addresses cannot pass `origin-unlocked`,
  because the rest are `skipped`.

**Labels and detection:**

- Behind CloudFront, an AWS load balancer whose own WAF answers may read `edge`,
  because AWS WAF runs on both. `origin-unlocked` still fires.
- Without `cryptography`, w4f cannot recognise a TLS-inspecting proxy by its
  certificate if its CA is not trusted on the machine. Install `w4f[full]`.

## Request headers (`--header`)

Use this on authorised tests when the programme's rules ask you to identify
yourself. It is not a way past a WAF, and headers that could serve as one are
refused.

| Form | Use |
|---|---|
| `--header "Name: value"` | one header. Repeatable. Quote the whole header |
| `--header @FILE` | one `Name: value` per line; blank lines and lines starting with `#` are ignored. Use it for anything secret: a value on the command line is visible in the process list, in shell history and often in CI logs |
| `headers=` in Python | a mapping, or a list of `(name, value)` pairs, for `fingerprint_host()` |

The headers go on every HTTP request w4f makes: the GET, `--verify`, `--ws`,
`--grpc` and `--check-origin`. A `User-Agent` replaces w4f's own.

A header that can't be used exits 2 before anything is sent (`ValueError` in
Python). The message never shows the value. Refused are:

- empty values, control characters, non-ASCII text, the same name twice, values over
  1,024 characters, and more than 16 headers;
- headers that w4f or the connection controls, such as `Host`, `Connection`,
  `Content-Type` and `Accept`;
- headers that change the response being measured, such as `Accept-*`, `Range`,
  `If-*`, `Cache-Control`, and method or URL overrides;
- headers that claim another source or a clearance, such as `Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, `Via`, `Cookie`, and any name containing `bypass`.

This list covers well-known headers and is not exhaustive. A product can give a
meaning to any name, so choose one that only identifies you. `Authorization` is
allowed.

### After a redirect

The headers go to the host you scanned, and after a redirect also to:

- the same name with or without `www.`;
- names below the scanned one, such as `shop.example.com` if you scanned
  `example.com`.

Every other host gets none of them, and w4f's own `User-Agent`. That includes names
beside the scanned one: if you scanned `www.example.com`, then `api.example.com` gets
nothing. Scan it by name instead.

- **A redirected host must present a valid certificate.** Otherwise w4f still
  fetches the page, without the headers. The scanned host itself receives them even
  if its certificate is not valid.
- **A redirect whose address contains a value is followed only on the scanned host.**
  Otherwise w4f stops, reports the response it has and sets
  `tls.http.redirect_stopped`. A short, common value such as `true` can match by
  chance, so choose a distinctive one. A value that is part of the scanned name
  doesn't count.
- **Scanning a shared suffix is a gap.** Names below a suffix such as `github.io`
  belong to other people. For the suffixes w4f knows, they get nothing. Its list is
  short, so don't use `--header` when the target is a hosting platform's own domain.

### What is hidden in the output

Servers sometimes repeat a request in their answer. w4f reads and judges the answer
as it came, so hiding a value changes no verdict. Only a
[stopped redirect](#after-a-redirect) can. Before storing or showing text from the
answer, it replaces these with `[redacted]`:

- the whole value of each header;
- for headers other than `User-Agent`, what follows the first space or colon, as in
  `Bearer <token>`, and each `name=<value>` in it;
- the password in `Basic` credentials, and the decoded `user:password`;
- each of these in any letter case, or URL-encoded, HTML- or JSON-escaped, or base64.

These stay visible:

- **anything under 3 characters**;
- **a value the server changed** in another way, for example by shortening, hashing or
  reversing it, or by encoding every letter;
- **one word of a longer value**, such as the word `Security` from a `User-Agent`.

So check the output before you share it, as with any scan. The names of the headers
are listed in `request_headers` if an HTTP request was made.

### Before you use it

- **Results may differ from an ordinary visitor's.** An edge can treat an identified
  or unusual client differently, for example by blocking it or letting it through.
- **With `--check-origin` the header goes to every address checked**, declared or
  found in DNS. An outdated address may belong to someone else by now, who would then
  receive it.
- **Never put a secret that your origin checks for in it**, such as the header your
  CDN adds to prove a request came through it. A closed origin would then answer, and
  read `serves-site`.

## HTML report

`--html FILE` writes a self-contained HTML report — summary cards (protected /
origin-exposed / inconsistent / cert-mismatch / errors), a findings section with
the hosts that need a look (worst first), and the full host table. Inline CSS, no
scripts, no external loads; every value from the remote host is HTML-escaped. A
shareable deliverable for a report or a team channel.

## Metrics

`--metrics FILE` writes Prometheus text — exposure counts by state,
hosts by edge vendor, errors, mTLS, inconsistent/origin-candidate counts, and
(with `--baseline`) `w4f_regressions`. Point a node_exporter textfile
collector at it, or scrape the file, to dashboard and alert on exposure over
time.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | every host was scanned |
| 1 | at least one host had an error; results are still written |
| 2 | invalid options, no targets, or an unreadable target or known-origins file |
| 3 | `--baseline` only: the scan is clean but a host regressed vs the baseline |
| 4 | `--fail-on` only: a host matched a gated finding (see below) |

Exit 1 (a host errored) takes precedence over 3, so a scheduled run should treat
**both** 1 and 3 as "look at this" — an errored host can mask a regression.

### Validating a calibration change with `--baseline`

A regression is a host that lost protection (the page). `--baseline` also
surfaces the **opposite** direction: a host whose exposure moved to a
*more-protected* state (e.g. `DIRECT → PROTECTED`) is reported as `improved` —
never a regression, never a page, and it does **not** change the exit code. It is
the review list when you change detection calibration: a host softened without
justification is a false-safe. The console diff header shows the count
(`N improved (verify)`), each such line is tagged `(improved — verify)`, and
`diff_results()` returns the `improved` count. To validate a calibration change,
run the old and new builds over the same hosts with `--json`, diff them, and
confirm every `improved` host genuinely gained protection.

### `--fail-on` — gate CI on findings

By default w4f exits 0 whatever it finds (an error forces 1, a baseline
regression 3). `--fail-on COND[,COND...]` makes a chosen finding fail the run
with **exit 4**, so a security finding can break a pipeline without parsing the
JSON. Each condition reads a field the scan already collected and sends nothing
itself:

| Condition | Fires when a host is |
|---|---|
| `origin-exposed` | exposure `ORIGIN_EXPOSED` (edge bypassable, raw origin reachable) |
| `cert-expired` / `cert-expiring` | leaf certificate expired / within the soon window |
| `cert-weak` | weak signature hash or undersized key |
| `block` | serving a WAF/edge block page |
| `mtls` | requiring a client certificate |
| `interception` | reached through a TLS-inspection middlebox |
| `unknown-edge` / `ambiguous` | attributed to no edge / to more than one |
| `origin-confirmed` / `origin-unlocked` | serving its site from an origin / declaring an origin not shown to refuse. Both need [`--check-origin`](#gates) |
| `any` | matching any of the above |

`error` is not a condition — an errored host already forces exit 1. When
`--fail-on` is set and matches, exit 4 takes precedence over 1 and 3 (it is the
gate you asked for); on no match the usual 0/1/3 applies. w4f prints a one-line
`fail-on: <n> <condition>, …` summary to stderr. An unknown condition or a spec
that names none (`--fail-on ""`, `--fail-on ,`) is a usage error (exit 2), never
a silently disabled gate — a safety check that quietly does nothing is worse
than none.

The `cert-expired`, `cert-expiring` and `cert-weak` conditions need the
`cryptography` package (the `w4f[full]` extra): without it certificates are not
parsed, so those conditions can never match. Rather than pass the gate silently,
w4f **warns** when such a condition is gated without `cryptography`, and **errors
(exit 2)** when the gate is made *only* of those conditions — a wholly
unevaluable gate is as unsafe as an empty one.

```bash
# break the build if any monitored host exposes its origin or ships a bad cert
w4f --target-json hosts.json --fail-on origin-exposed,cert-expired,cert-weak --quiet
```

## Examples

```bash
# host, state and product
jq -r '.[] | [.hostport, .attribution.state, .attribution.vendor // "-"] | @tsv' out.json

# hosts behind a given product
jq -r '.[] | select(.attribution.vendor == "cloudflare") | .hostport' out.json

# results based only on headers or cookies
jq -r '.[] | select(.attribution.state == "ATTRIBUTED")
  | select(.attribution.basis - ["headers", "cookies"] == []) | .hostport' out.json

# certificate public key hashes
jq -r '.[] | [.hostport, .tls.cert.spki_sha256 // "-"] | @tsv' out.json
```
