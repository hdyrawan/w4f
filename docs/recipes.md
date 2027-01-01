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
sibling shows no sign of one, or is exposed:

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

## Prove your origins refuse direct requests (your own systems only)

Run this after every firewall, DNS or load-balancer change, and on a schedule. It
fails the job if an origin serves the site without the CDN or WAF, or if w4f could
not show that it refuses.

Before you start:

1. **Run it from outside the origin's allowlist.** A GitHub-hosted runner is
   usually fine. A self-hosted runner or VPN that the origin trusts is let in and
   makes a closed origin look open.
2. **Pick a stable page.** It should be over 1 KB, mostly text, and the same on
   every request, such as an "about" page. Check the size with
   `curl -s https://www.example.com/about | wc -c`.
3. **Let the runner through the edge.** If the CDN or WAF blocks or challenges it,
   there is nothing to compare with and every origin reads `unproven`. Allow the
   runner at the edge only, never at the origin, or pick a `--path` the edge does
   not challenge.
4. **Store the origins as a secret**, here `W4F_ORIGINS`, one per line:

   ```text
   www.example.com 203.0.113.50
   www.example.com origin-lb.example.com:8443
   ```

   Check that the addresses are still yours. A stale entry sends the request to
   whoever has that address now.

```yaml
name: origin check
on:
  schedule: [{ cron: "30 6 * * *" }]   # daily
  workflow_dispatch:
permissions:
  contents: read
jobs:
  origins:
    runs-on: ubuntu-latest              # must be outside the origin's allowlist
    steps:
      - run: pipx install "w4f[full]"
      - name: Check the origins
        env:
          W4F_ORIGINS: ${{ secrets.W4F_ORIGINS }}
        run: |
          umask 077
          origins="$RUNNER_TEMP/origins.txt"
          trap 'rm -f "$origins"' EXIT
          printf '%s\n' "$W4F_ORIGINS" > "$origins"
          w4f --target www.example.com --path /about \
            --check-origin --known-origins "$origins" \
            --fail-on origin-unlocked,origin-confirmed \
            --quiet --json "$RUNNER_TEMP/checks.json"
      - name: Show what happened, without addresses
        if: failure()
        run: |
          [ -f "$RUNNER_TEMP/checks.json" ] || exit 0
          jq -r '.[] | .hostport as $h | .exposure.origin_checks[]?
            | [$h, .state, .reason] | @tsv' "$RUNNER_TEMP/checks.json"
```

With the [GitHub Action](../README.md#continuous-integration) the steps are:

```yaml
      - name: Write the origins file
        env:
          W4F_ORIGINS: ${{ secrets.W4F_ORIGINS }}
        run: |
          umask 077
          printf '%s\n' "$W4F_ORIGINS" > "$RUNNER_TEMP/origins.txt"
      - uses: hdyrawan/w4f@v0.40.0
        with:
          target: www.example.com
          fail-on: origin-unlocked,origin-confirmed
          sarif-file: ${{ runner.temp }}/w4f.sarif
          json-file: ${{ runner.temp }}/checks.json
          args: --path /about --check-origin --known-origins ${{ runner.temp }}/origins.txt --quiet
```

The action's `exit-code` output has the values below. `--quiet` belongs in `args`
here too. Keep the "Show what happened" step from the first version: it reads the
same `checks.json`.

| Exit code | Meaning |
|---|---|
| 0 | every declared origin refused or was unreachable, from this runner |
| 4 | an origin served the site, or was not shown to refuse. The last step says which, and why |
| 2 | the check never ran: a bad option, or a missing or malformed secret |
| 1 | a host in the run failed to scan. With the gate above, a declared origin of that host gives 4 instead |

Keep `--quiet`, and don't publish the reports: the console, JSON, Markdown, HTML
and SARIF all contain the origin addresses. The [limits][limits] explain what
a passing run does not prove. In particular, only the declared port is tested,
and only over TLS: an origin that still serves the site over plain HTTP on port 80
passes. List IPv6 origins in a separate run with its own secret, so that they are
compared with the edge over IPv6.

[limits]: output.md#limits

## Identify yourself to a testing programme

If the programme's rules ask for a header or a `User-Agent` on every request, add it
with `--header`. Scan only what the programme puts in scope:

```bash
w4f --target-file scope.txt --header "X-Researcher: your-handle" --quiet --json out.json
```

If the value is secret, put it in a file. In a GitHub Actions job this is the only
form that works: the action splits `args` at every space, even inside quotes, and
prints them in the log.

```yaml
      - name: Write the header file
        env:
          W4F_HEADER: ${{ secrets.W4F_HEADER }}     # X-Researcher: your-token
        run: |
          umask 077
          printf '%s\n' "$W4F_HEADER" > "$RUNNER_TEMP/header.txt"
      - uses: hdyrawan/w4f@v0.40.0
        with:
          target-file: scope.txt
          args: --header @${{ runner.temp }}/header.txt
```

An empty file, for example from a missing secret, exits 2 before anything is sent.
See [request headers](output.md#request-headers---header) for what is refused and
which redirects receive the header.

## Watch for protection regressions (continuous monitoring)

Scan on a schedule, keep the last run, and alert when a host's protection drops
— a WAF that vanished, a host that became reachable around its edge, a cert that
rotated. `--baseline` compares against a previous `--json` and exits 3 on a
regression:

```bash
w4f --target-file scope.txt --quiet --json new.json --baseline last.json || notify "w4f: protection regressed"
# keep the last good record of a host that errored this time
jq -s '(.[0] | map({(.hostport): .}) | add // {}) as $old
  | .[1] | map(if .error and $old[.hostport] then $old[.hostport] else . end)' \
  last.json new.json > merged.json && mv merged.json last.json
```

Don't simply replace `last.json` with the new file. If a host times out while its WAF
is being removed, the next run would have nothing to compare with.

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

Some filters refuse the request without saying who they are. ModSecurity with the OWASP
Core Rule Set answers with the web server's ordinary 403 page. If a normal request for
`/` was accepted, w4f then reports that something probably filters requests, and `DIRECT` becomes
`EDGE_UNVERIFIED`:

```bash
w4f --target-file scope.txt --verify --quiet --json out.json
jq -r '.[] | select(.request_filter) | [.hostport, .request_filter.probe] | @tsv' out.json
```

This shows that a filter is probably there, not that it works, and it may be the application
itself. Leave `--path` at `/`: with another path there is nothing to compare. The
[reference](output.md#what---verify-can-say) lists what counts and what stays silent.

Otherwise `verify` says what the request showed: `not-refused`, or `inconclusive` with the
reason. Neither means that there is no WAF. To list the hosts that were unclear:

```bash
jq -r '.[] | select(.verify.outcome == "inconclusive") | [.hostport, .verify.why] | @tsv' out.json
```

## Collect the full evidence for one host

```bash
w4f --target api.example.com -v
```
