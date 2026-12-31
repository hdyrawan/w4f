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
| `block` | a block page was recognised. `source` is `passive`, or `verify` if `--verify` provoked it |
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
finding".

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
anything extra.

```json
"exposure": {
  "exposure": "ORIGIN_EXPOSED",
  "edge": "cloudflare",
  "reason": "cloudflare is claimed only by a spoofable header/cookie, but the address is a raw origin — the edge may be bypassable",
  "inconsistent": true,
  "protected_siblings": ["www.example.com"]
}
```

| State | Meaning |
|---|---|
| `PROTECTED` | a resolved IP is inside the detected edge's published range, **or** the edge returned its own block page (passive, or provoked by `--verify`) — a `confirmed_by` field records which |
| `ORIGIN_EXPOSED` | the edge is claimed only by a spoofable header/cookie **and** the address is a raw origin — the CDN/WAF may be bypassable |
| `EDGE_UNVERIFIED` | there is evidence of an edge, but the IP can't be confirmed as the edge's (the vendor publishes no ranges, the header contradicts them, or the evidence is too weak to pick a vendor) — an honest unknown, not an accusation |
| `DIRECT` | no edge was recognised; the host is reached directly |
| `UNKNOWN` | not enough to say (no address, an error, or interception) |

`inconsistent` is set when a sibling under the same registrable domain is
`PROTECTED` while this host is `ORIGIN_EXPOSED` or `DIRECT`; `protected_siblings`
names a few of them.

`origin_candidates` records raw-origin IPs that bypass the edge, from two
sources. **Always** (no flag needed), if a host's own A-record holds a real edge
IP *and* another IP outside every known edge range whose reverse DNS is a raw
hosting origin — the classic "origin left in DNS next to the CDN" — that IP is
recorded with `"via": "rrset"`. **With `--origins`**, w4f additionally resolves
the certificate's SAN siblings that share the target's registrable domain (DNS
only — the siblings are never fetched) and records any that resolve to a raw
origin outside every edge range:

```json
"origin_candidates": [
  {"name": "www.example.com", "ips": ["203.0.113.50"], "via": "rrset",
   "why": "a raw-origin IP shares this name's A-record with the edge, outside every edge range — reachable directly, bypassing it"},
  {"name": "api.example.com", "ips": ["203.0.113.9"],
   "why": "SAN sibling resolves outside any known edge range and its reverse DNS is a raw hosting origin"}
]
```

Both require the same two-part evidence — outside every edge range **and** a raw
hosting PTR — so a CDN's own BYOIP address (outside the published list but with no
hosting PTR) is never accused. This is a lead to verify, not a confirmed origin. A
`PROTECTED` host can carry candidates — that is the headline case (the host is
behind the WAF, but its A-record or a sibling leaks the origin). An
`origin_candidates` host also raises a
`w4f/origin-candidate` SARIF finding. In `--csv` the state and the flag are the `exposure` and
`inconsistent` columns; in `--sarif` an `ORIGIN_EXPOSED` host also raises a
`w4f/origin-exposed` finding.

## HTML report

`--html FILE` writes a self-contained HTML report — summary cards (protected /
origin-exposed / inconsistent / cert-mismatch / errors), a findings section with
the hosts that need a look (worst first), and the full host table. Inline CSS, no
scripts, no external loads; every value from the remote host is HTML-escaped. A
shareable deliverable for a report or a team channel.

## Metrics

`--metrics FILE` writes Prometheus text — exposure counts by state,
hosts by edge vendor, errors, mTLS, inconsistent/origin-candidate counts, and
(with `--baseline`) `w4f_regressions_total`. Point a node_exporter textfile
collector at it, or scrape the file, to dashboard and alert on exposure over
time.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | every host was scanned |
| 1 | at least one host had an error; results are still written |
| 2 | invalid options, no targets, or an unreadable target file |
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
JSON. Each condition reads a field the scan already collected — no new probe:

| Condition | Fires when a host is |
|---|---|
| `origin-exposed` | exposure `ORIGIN_EXPOSED` (edge bypassable, raw origin reachable) |
| `cert-expired` / `cert-expiring` | leaf certificate expired / within the soon window |
| `cert-weak` | weak signature hash or undersized key |
| `block` | serving a WAF/edge block page |
| `mtls` | requiring a client certificate |
| `interception` | reached through a TLS-inspection middlebox |
| `unknown-edge` / `ambiguous` | attributed to no edge / to more than one |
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
