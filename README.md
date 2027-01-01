# w4f

[![CI](https://github.com/hdyrawan/w4f/actions/workflows/ci.yml/badge.svg)](https://github.com/hdyrawan/w4f/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/w4f)](https://pypi.org/project/w4f/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/hdyrawan/w4f/blob/main/LICENSE)

w4f identifies the CDN, WAF or load balancer in front of a TLS host, shows the
evidence for each answer, and says whether that edge is actually in the path or
the origin is reachable around it.

By default it is passive: DNS lookups, a TLS handshake, and an ordinary GET —
the same traffic a browser sends, so it is safe to run against production and
other systems you are authorised to look at but not to probe. It compares what
comes back (IP ranges, certificate, CNAME, PTR, DNS HTTPS/SVCB records, headers,
cookies) with signatures for 161 products. When the evidence is thin or contradictory it
reports `UNKNOWN` or `AMBIGUOUS` instead of picking a name.

**Why another one?** Most edge/WAF detectors stop at a name. w4f adds what
security engineers actually need. It tells you when a WAF is *advertised but
bypassable* — the header says Cloudflare while a sibling address in the same
A-record is a raw origin — so the thing you are counting on may not be in the
path. It reports calibrated confidence and an honest `UNKNOWN` instead of a coin
flip. And on the same passive pass it surfaces the TLS-hygiene findings a fleet
sweep wants anyway: an **expired** or soon-expiring certificate, **weak crypto**
(SHA-1 signature, undersized key), and a certificate that does not cover the
host. Every answer carries its evidence; its behaviour is checked against a
[reproducible benchmark](scripts/benchmark.py) in CI.

And it is built to run unattended: a [one-line GitHub Action](#continuous-integration)
scans a fleet, writes SARIF for code scanning, and fails the build on a finding
(an exposed origin, an expiring certificate) — so the exposure check runs on
every push, not just when someone remembers to.

```console
$ w4f --target-file hosts.txt
HOST                  EDGE        CONF     BASIS                TLS     CERT               HTTP NOTES
www.example.com:443   cloudflare  HIGH 82  net+cert+cname+http  1.3 h2  Cloudflare 73d     200
shop.example.net:443  AMBIGUOUS   MED 42   cname+ptr+http       1.3 h2  Amazon 60d         200
api.example.io:443    cloudflare  MED 37   http                 1.3 h2  Let's Encrypt 44d  200  ORIGIN-CAND 1
old.example.org:443   unknown     -        http                 1.2 h1  Internal CA -12d   200  CERT-EXPIRED CERT-WEAK
cdn.example.net:443   akamai      LOW 20   cname                -       -                  -    ERR connect failed: timed out

shop.example.net:443
  EDGE    AMBIGUOUS
    aws-cloudfront                MEDIUM 42
    cloudflare                    MEDIUM 37
  BASIS
    aws-cloudfront      cname + ptr + http
    cloudflare          net + http
```

(Sample data, trimmed. Hosts that need a closer look get a block below the table.)

## Install

Requires Python 3.10 or later.

```bash
pipx install "w4f[full]"
```

The `full` extra adds `cryptography` for certificate details and `dnspython` for
CNAME and PTR lookups. w4f runs without them, but those signals drive most of
the stronger results, so install them unless you can't.

No Python environment to set up? Download a single self-contained file from the
[releases page](https://github.com/hdyrawan/w4f/releases) and run it with any
Python 3.10+:

```bash
python3 w4f.pyz --target example.com
```

The `.pyz` runs in stdlib-only mode (no certificate or DNS-alias signals);
`pipx install "w4f[full]"` gives the complete signal set.

Prefer a container? Build and run it with the full signal set, no Python setup:

```bash
docker build -t w4f .
docker run --rm w4f --target example.com
```

The image runs as a non-root user and makes only outbound DNS/TLS/HTTP.

## Usage

```bash
w4f --target api.example.com                 # one host; --target is repeatable
w4f --target api.example.com:8443            # another port
w4f --target-file hosts.txt                  # one host[:port] per line
subfinder -d example.com -silent | w4f       # read hosts from stdin
subfinder -d example.com | httpx -silent | w4f   # or URLs from httpx
cat httpx.jsonl | w4f                        # or httpx -json lines

w4f --target api.example.com -v              # full evidence for every host
w4f --target-file hosts.txt --quiet --json out.json
w4f --target-file hosts.txt --delay 0.5      # slow down for large lists

w4f --list-signatures                        # every product w4f detects (no scan)
w4f --list-signatures | grep -i cloudflare   # does it detect my stack?
w4f --list-signatures json                   # machine-readable coverage table
```

Some bug bounty and testing programmes ask for a header that identifies you on
every request. `--header` adds it, and `@FILE` keeps the value off the command line:

```bash
w4f --target www.example.com --header "X-Researcher: your-handle"
w4f --target www.example.com --header "User-Agent: example-scan/1.0 (you@example.org)"
w4f --target www.example.com --header @headers.txt     # one header per line
```

It is for identification only: well-known headers that would change the answer or
claim another source are refused. If a server repeats the value, w4f hides it in the
output when it recognises it. The [output reference][header] says what is hidden,
what isn't, and which redirects receive the header.

`--list-signatures` prints the full [detection table][coverage] — every product,
its role (edge / add-on / origin) and the signals that carry it — so you can
check whether your CDN or WAF is covered without running a scan or reading source.

`--html report.html` writes a self-contained, shareable HTML report of a sweep.

For continuous monitoring, `--baseline old.json` compares the scan against a
previous `--json` and reports regressions — a WAF that disappeared, a host that
became origin-exposed, a rotated certificate — exiting 3 when one is found. To
gate a pipeline on a finding, `--fail-on` exits 4 when any host matches a
condition (`origin-exposed`, `cert-expired`, `cert-weak`, `block`, `mtls`,
`interception`, …):

```bash
w4f --target-json hosts.json --fail-on origin-exposed,cert-expired,cert-weak --quiet
```

Results can also be written as CSV, Markdown or SARIF. `w4f --help` lists every
option, and the [output reference][output] covers the JSON fields, error classes
and exit codes.
Common pipelines are in [recipes][recipes].

From Python:

```python
from w4f import fingerprint_host

result = fingerprint_host("api.example.com")     # headers={"X-Researcher": "your-handle"}
att = result["attribution"]
print(att["state"], att["vendor"], att["score"], att["basis"])
# ATTRIBUTED cloudflare 82 ['netblock', 'cert', 'cname', 'headers']
```

Scan failures are returned in `result["error"]` rather than raised.

## Reading the results

Each kind of evidence counts once towards a score:

| Basis | Points | Evidence |
|---|---|---|
| `net` | 30 | IP address in a known vendor range |
| `cert` | 25 | certificate issuer or organisation |
| `cname` | 20 | DNS alias to a vendor domain |
| `ptr` | 15 | reverse DNS |
| `http` | 7 | response headers |
| `cookie` | 3 | cookies |

70 and above is `HIGH`, 30 to 69 is `MED`, anything lower is `LOW`. The score is
not a probability. Look at the basis first: a result based only on `http` or
`cookie` rests on text that the server can set to anything.

| State | Meaning |
|---|---|
| `ATTRIBUTED` | one product fits best |
| `AMBIGUOUS` | two or more products have similarly strong evidence |
| `UNKNOWN` | nothing matched, or only weak matches that can't be separated |
| `INTERCEPTED` | a TLS inspection device on your own network answered instead |
| `ERROR` | the host couldn't be probed and DNS gave no clue |

If the only match is a web server such as nginx, the `EDGE` column shows
`unknown (nginx)`. No CDN or WAF was recognised, which doesn't mean there isn't
one. The [attribution model][model] explains the rules in full.

## Exposure: is the edge actually in the path?

Naming the WAF is only half the question. For each host w4f also reports
`exposure`, derived only from what the passive scan already collected (the
resolved IP against the vendor's published ranges, reverse DNS, and the
certificate's own SAN list):

| Exposure | Meaning |
|---|---|
| `PROTECTED` | the address is inside the detected edge's published range, **or** the edge returned its own block page (passive, or provoked by `--verify`) — proof it is inline |
| `ORIGIN_EXPOSED` | the edge is claimed only by a label any server can send, but the address is a raw origin — the CDN/WAF may be bypassable |
| `EDGE_UNVERIFIED` | an edge was named but the address can't be confirmed as its own; an honest unknown, not an accusation |
| `DIRECT` | no CDN or WAF recognised. A silent one can't be ruled out |

When several hosts share a domain, w4f flags the inconsistent ones — the apex
behind the WAF while `api.` or `legacy.` shows no sign of one:

```console
$ subfinder -d example.com -silent | httpx -silent | w4f
HOST                   EDGE          NOTES
www.example.com:443    cloudflare    PROTECTED
api.example.com:443    cloudflare    ORIGIN-EXPOSED  INCONSISTENT
legacy.example.com:443 unknown       DIRECT  INCONSISTENT

api.example.com:443
  EDGE      cloudflare    LOW 7
  EXPOSURE  ORIGIN EXPOSED — cloudflare is claimed only by a label any server can
            send, but the address is a raw origin — the edge may be bypassable
            INCONSISTENT — a sibling is protected: www.example.com
```

An `ORIGIN_EXPOSED` host is written as a `w4f/origin-exposed` finding in
`--sarif`, so it drops straight into a code-scanning dashboard. Exposure is a
lead to verify, never a guarantee — see the [output reference][output].

### Finding leaked origins passively (`--origins`)

A certificate often vouches for sibling hostnames in its SAN. With `--origins`,
w4f resolves the siblings that share the target's own domain (DNS only — it
never fetches them unless `--check-origin` is set) and flags any that resolve to a raw origin outside the edge
range. That is a WAF-bypass lead the active origin-finders use Censys or Shodan
for, found here from the certificate alone:

```console
$ w4f --target www.example.com --origins
www.example.com:443   cloudflare   PROTECTED   ORIGIN-CAND 1
  ORIGIN?   possible origin via SAN — api.example.com -> 203.0.113.9 (raw origin PTR, outside the edge range)
```

Only SAN names that share the target's own registrable domain are ever resolved
(by a curated heuristic, so a shared CDN certificate's other customers are never
touched). It is a lead to confirm, not a found origin. Hosts where
no edge was recognised are skipped, as there is nothing to bypass.

### Checking that your origin refuses direct requests (`--check-origin`)

A WAF only helps if nobody can go around it. If you own the site, tell w4f where
the origin is and it asks that address for the site directly:

```console
$ w4f --target www.example.com --check-origin --known-origin www.example.com=203.0.113.51
www.example.com:443
  cloudflare                    MEDIUM 37
  net + http   (cloud)
  CHECKED 203.0.113.51:443  refused      declared
          refused from this vantage: it demands a client certificate (basis: client-certificate)
          client certificate required
```

If the origin serves the site, the host becomes `ORIGIN_EXPOSED`. If the evidence
settles nothing, w4f says `unproven`. `--fail-on origin-unlocked` fails a pipeline
unless every origin you declared refused or could not be reached.

This is an active check: one ordinary GET to each origin, with no attack payload.
Use it only on systems you are authorised to test, and run it from outside the
origin's allowlist. Only the declared port is tested, and only over TLS, so an
origin that also serves the site over plain HTTP is not noticed. The [origin check reference][origin-check] covers the results
and their limits, and there is a [complete CI recipe][recipes].

## How it compares

Most edge tools answer *"what WAF or CDN is this?"* w4f answers that too, but its
focus is the question they leave out: *"is that edge actually in the path?"*

| Tool | Probing | Primary question | Flags origin exposure |
|---|---|---|---|
| **w4f** | **passive** | which edge, and is it in the path | **yes, passively** |
| wafw00f, whatwaf, identYwaf | active | which WAF | no |
| httpx | active | general HTTP probing (status, TLS, tech) | no |
| cdncheck | passive lookup | which CDN/cloud owns the IP | no |
| nuclei | active | templated detection | no |
| Wappalyzer / wappalyzergo | passive | which technologies | no |
| CloudFlair, CloudFail | active + third-party scan APIs | find the hidden origin IP | by a different method |

Three honest distinctions:

- The WAF fingerprinters probe with attack-shaped requests. w4f is passive by
  default, so it is appropriate against production and other systems you are authorised to look
  at but not to probe. `cdncheck` and `wappalyzergo` are passive too, but they
  classify an address or list technologies — neither judges whether the origin is
  reachable around the edge, or whether protection is consistent across a domain.
- The origin-finders (CloudFlair, CloudFail) target the same bypass question, but
  actively — querying Censys/Shodan-style internet-scan data and brute-forcing
  DNS. w4f does not *find* a concealed origin; it flags *exposure* from what the
  passive scan already sees, with no third-party data.
- It is built to live in a pipeline, not just a terminal. The same pass emits
  SARIF for a code-scanning dashboard, compares against a `--baseline` to catch
  regressions, and gates with `--fail-on` (a distinct exit code when any host is
  origin-exposed, carries an expiring or weak certificate, and so on) — so a
  fleet can be watched by CI rather than re-read by a person. The interactive
  fingerprinters are built for a person at a prompt.

What w4f is **not**: it does not carry the largest WAF table (wafw00f and
identYwaf cover more), it does not suggest bypass tampers (whatwaf does), and it
is not a single Go binary at httpx's throughput. Its niche is the passive
discipline, the exposure engine, and calibrated, benchmarked confidence. You
don't have to take the accuracy on trust — [docs/accuracy.md][accuracy] shows
how to cross-check w4f's answers against independent network ownership on your
own scan.

## Continuous integration

w4f is built to run unattended. The GitHub Action wraps a scan, writes SARIF for
code scanning, and gates the job on findings:

```yaml
- uses: hdyrawan/w4f@v0.40.0          # or @main
  id: w4f
  with:
    target: |
      example.com
      www.example.com
    fail-on: origin-exposed,cert-expired,interception
    soft-fail: "true"                 # keep the SARIF even when the gate trips
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.w4f.outputs.sarif-file }}
```

A full runnable example — with the SARIF upload and a scheduled sweep — is in
[`.github/workflows/w4f-example.yml`](.github/workflows/w4f-example.yml). The
action takes `target` / `target-json` / `target-file`, passes extra flags
through `args`, and exposes `sarif-file` and `exit-code` as outputs.

Outside Actions it is the same one pass. `--fail-on` turns any of these findings
into a distinct exit code so a pipeline can gate without parsing the JSON:
`origin-exposed`, `cert-expired`, `cert-expiring`, `cert-weak`, `block`, `mtls`,
`interception`, `unknown-edge`, `ambiguous` (or `any`), plus `origin-confirmed`
and `origin-unlocked` with `--check-origin`. The exit contract is
**0** all clean · **1** a host errored · **2** a usage error · **3** a
`--baseline` regression · **4** a `--fail-on` condition matched. Pair `--baseline
old.json` with a scheduled run to alert the moment a host that used to be
protected goes exposed.

## Active checks

Some WAFs, including FortiWeb, F5 ASM and AWS WAF, can look like an ordinary
server until they block something. `--verify` sends one more request, with a
`<script>` tag and `' OR '1'='1` in the query string, and checks the reply for a
known block page. If the request is refused without naming a product, while an ordinary
one is accepted, w4f reports that [something probably filters requests][verify], but not what. Otherwise it
says that the request was not refused, or why it could not tell. Neither rules out a WAF.

That request is meant to look like an attack. It will probably be logged and may
trigger alerts or get your address blocked, so only use `--verify` on systems you
are authorised to test.

`--ws PATH` and `--grpc` also send one extra request each, to test for WebSocket
and gRPC support. `--check-origin`, described [above](#checking-that-your-origin-refuses-direct-requests---check-origin),
contacts origin servers directly. All four are off by default.

## Limitations

- An unrecognised edge is not proof that a host is unprotected. A passive scan
  can't rule out a WAF.
- Coverage is uneven. Large CDNs are matched on several kinds of evidence, while
  many smaller ones have only one. IP ranges are included for 26 products.
- Vendors change their headers and ranges. If a result looks wrong, compare it
  with the `-v` output and please open an issue.
- Certificates are read but not trusted, so expired and self-signed ones still
  give results. The reported SPKI hash is whatever the server presented, not
  proof of its identity.
- Output can include internal addresses, origin addresses and certificate details.
  Check it before sharing.

## Contributing

Bug reports about wrong or missing results are the most useful contribution.
Include the `-v` output with hostnames and addresses you don't want public
removed.

Each product is a small file in [`w4f/signatures/`][signatures]. To add one, copy
`_template.py` and include a test that matches and a test that must not. The
[signature guide][guide] has the details.

```bash
git clone https://github.com/hdyrawan/w4f.git && cd w4f
pip install -e ".[dev]"
python -m pytest
```

The tests run offline against a local TLS server.

## License

[MIT](https://github.com/hdyrawan/w4f/blob/main/LICENSE)

[output]: https://github.com/hdyrawan/w4f/blob/main/docs/output.md
[header]: https://github.com/hdyrawan/w4f/blob/main/docs/output.md#request-headers---header
[verify]: https://github.com/hdyrawan/w4f/blob/main/docs/output.md#what---verify-can-say
[origin-check]: https://github.com/hdyrawan/w4f/blob/main/docs/output.md#origin-check---check-origin
[recipes]: https://github.com/hdyrawan/w4f/blob/main/docs/recipes.md
[coverage]: https://github.com/hdyrawan/w4f/blob/main/docs/coverage.md
[model]: https://github.com/hdyrawan/w4f/blob/main/docs/attribution-model.md
[guide]: https://github.com/hdyrawan/w4f/blob/main/docs/vendor-signatures.md
[accuracy]: https://github.com/hdyrawan/w4f/blob/main/docs/accuracy.md
[signatures]: https://github.com/hdyrawan/w4f/tree/main/w4f/signatures
