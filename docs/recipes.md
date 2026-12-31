# Recipes

Common ways to run w4f. Everything here is passive (DNS, one TLS handshake, one
GET per host) unless it says otherwise.

## Fit it into a recon pipeline

w4f reads hosts, URLs, or `httpx`/`subfinder` JSON lines from stdin, so it drops
in after the usual steps:

```bash
subfinder -d example.com -silent | httpx -silent | w4f
```

## Find where the edge is bypassable, across a scope

The `exposure` field says whether the detected CDN/WAF is actually in the path.
Pull the hosts where it probably isn't — a WAF is advertised but the address is
a raw origin:

```bash
w4f --target-file scope.txt --quiet --json out.json
jq -r '.[] | select(.exposure.exposure == "ORIGIN_EXPOSED")
  | [.hostport, .attribution.vendor, (.ips[0])] | @tsv' out.json
```

A host can be `PROTECTED` and still leak its origin — if a raw-origin IP sits
in the same A-record as the real edge IP, that IP bypasses the edge. w4f flags it
as an `origin_candidates` entry (`via: "rrset"`) on every run, no flag needed:

```bash
jq -r '.[] | .exposure.origin_candidates[]? | select(.via == "rrset")
  | [.name, (.ips | join(","))] | @tsv' out.json
```

Add `--origins` to also chase leaked origins from each certificate's SAN
siblings (DNS only, same-domain only); they appear in the same
`origin_candidates` list (SAN siblings have no `via` field):

```bash
w4f --target-file scope.txt --origins --quiet --json out.json
jq -r '.[] | .exposure.origin_candidates[]? | [.name, (.ips | join(","))] | @tsv' out.json
```

Or the inconsistently-protected ones — the apex is behind the WAF while a
sibling hangs bare:

```bash
jq -r '.[] | select(.exposure.inconsistent) | .hostport' out.json
```

## Everything behind one product

```bash
jq -r '.[] | select(.attribution.vendor == "cloudflare") | .hostport' out.json
```

## Only results you can trust on their own

Scores built only from headers or cookies are spoofable. Keep the ones with
hard evidence (an IP range, a certificate, or a DNS alias):

```bash
jq -r '.[] | select(.attribution.state == "ATTRIBUTED")
  | select(.attribution.basis - ["headers","cookies"] != []) | .hostport' out.json
```

## Feed a code-scanning dashboard

SARIF output files each unprotected-origin and WAF finding as a result, so it
uploads to GitHub code scanning or any SARIF viewer:

```bash
w4f --target-file scope.txt --quiet --sarif w4f.sarif
```

`ORIGIN_EXPOSED` hosts become `w4f/origin-exposed` findings; expired/weak
certificates, mTLS, block pages, cert mismatches and origin-candidate leads
each get their own `w4f/<kind>` rule.

## Gate a pipeline on a finding

`--fail-on` exits **4** when any host matches a condition, so a scan can break a
build without parsing the JSON. Any CI runner that checks the exit code works:

```bash
w4f --target-file scope.txt --quiet --fail-on origin-exposed,cert-expired,cert-weak
```

A full GitHub Actions job that scans a committed `scope.txt`, publishes every
finding to the Security tab, **and** fails the run on the important ones —
uploading the SARIF first so the dashboard is populated even when the gate trips:

```yaml
name: w4f edge audit
on:
  schedule: [{ cron: "0 6 * * 1" }]   # weekly
  workflow_dispatch:
permissions:
  contents: read
  security-events: write              # required by upload-sarif
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install w4f
      - name: Scan
        id: scan
        continue-on-error: true       # let the SARIF upload run before we gate
        run: >
          w4f --target-file scope.txt --quiet --sarif w4f.sarif
          --fail-on origin-exposed,cert-expired,cert-weak
      - name: Publish findings
        if: always()                  # populate the Security tab either way
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: w4f.sarif }
      - name: Fail on a gated finding
        if: steps.scan.outcome == 'failure'
        run: |
          echo "w4f: a gated finding is present (see the Security tab)"
          exit 1
```

Exit 4 (a gated finding) and exit 1 (a host errored) both read as a failing
`scan` step, so the job fails on either. Drop the `--fail-on` line to report to
the dashboard without failing the build.

## Watch for protection regressions (continuous monitoring)

Scan on a schedule, keep the last run, and alert when a host's protection drops
— a WAF that vanished, a host that became reachable around its edge, a cert that
rotated. `--baseline` compares against a previous `--json` and exits 3 on a
regression:

```bash
w4f --target-file scope.txt --quiet --json new.json --baseline last.json || notify "w4f: protection regressed"
mv new.json last.json
```

Emit metrics for a dashboard at the same time, then alert on the Prometheus side:

```bash
w4f --target-file scope.txt --quiet --json new.json --baseline last.json --metrics /var/lib/node_exporter/w4f.prom
```

## Confirm a silent WAF (authorised targets only)

Some WAFs look like an ordinary server until something is blocked. `--verify`
sends one attack-shaped request to tell them apart. It will be logged and may
get your address blocked, so use it only where you are authorised:

```bash
w4f --target api.example.com --verify
```

When the probe provokes the edge's own block page, w4f folds that proof back
into the exposure verdict: a WAF that is invisible to passive fingerprinting
(FortiWeb and AWS WAF are the classic cases) stops reading as `DIRECT` and
becomes `PROTECTED`, carrying `confirmed_by: block-page (verify)` so the
confirmation is never mistaken for passive evidence. The same reconciliation
applies to a block page the host hands back on an ordinary request
(`confirmed_by: block-page (passive)`). A block page from a *different* vendor
than the detected edge is treated as a conflict, never as confirmation, so a
genuine origin exposure is never masked.

## Collect the full evidence for one host

```bash
w4f --target api.example.com -v
```
