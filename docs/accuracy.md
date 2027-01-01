# Accuracy — and how to check it yourself

w4f's claim is *attribution you can verify*, not a leaderboard number. This page
says what the tool is measured against, what the numbers do and don't mean, and
gives you a way to reproduce the check on your **own** authorised scan.

## What "accurate" means here

w4f answers a narrow question per host — *which edge/CDN/WAF is in front of it,
and is the origin exposed?* — and attaches the evidence it used
(`netblock: … in …/13`, `cname: …`, `header server: …`). "Accurate" means:

- when it **attributes** an edge, the evidence genuinely points there, and
- when the evidence is weak or shared, it says **UNKNOWN** rather than guessing.

A calibrated UNKNOWN is a correct answer. A confident wrong vendor is the only
real failure, so the design is biased toward UNKNOWN on thin evidence (the
weak-close-call rule: if the top edge scores below the ambiguity floor and the
runner-up is within the margin, the state is UNKNOWN, not a coin-flip).

## The regression benchmark

`scripts/benchmark.py` runs a fixed corpus of synthetic fixtures
(`tests/fixtures/benchmark/corpus.jsonl`) through the real fingerprint +
attribution path and reports exact-match accuracy per evidence class.

```
python scripts/benchmark.py
```

Its purpose is **regression detection** — a signature change that breaks an
existing attribution shows up as a drop. It is *not* a field-accuracy claim:
the fixtures are hand-built from documented vendor signals, so a high score
means "the rules still fire as intended", not "the tool is right on the open
web". Treat it as a gate, not a trophy.

## Checking your own scan for weak and conflicting attributions

`scripts/validate.py` reads a w4f `--json` file you already produced and finds
the hosts where an attribution is most likely to be wrong. It makes **no network
calls and contacts no third-party service** — w4f's non-goals forbid whois-bulk
and enrichment APIs, and this tool honours that; it reasons only over the
evidence w4f already recorded.

```
python -m w4f --target-json hosts.json --json > scan.json   # your own scan
python scripts/validate.py scan.json                        # consistency report
python scripts/validate.py scan.json --conflicts            # only the problems
```

It separates edge attributions into three buckets:

- **strong-backed** — a netblock, CNAME or certificate stands behind the verdict.
- **WEAK-ONLY** — the verdict rests only on a spoofable header or cookie, with no
  hard evidence. These are the ones to verify (a `Server` header can be set to
  anything).
- **CONFLICT** — a *different* vendor matched on a strong class than the one w4f
  attributed. A genuine disagreement in the evidence, worth a look.

### Bringing your own independent signal

The strongest check is to compare w4f's answer against who actually owns the
resolved IP's network — independent of w4f's header/cookie evidence (though for
a netblock-backed verdict this overlaps what w4f already used, so the overall
agreement figure is only a genuinely independent check on the WEAK-ONLY subset).
w4f deliberately
ships no way to look that up (that would be the third-party enrichment the
non-goals rule out), so **you** supply it: a CSV of `ip,owner` lines you
produced however you like (your own RDAP/whois queries, a BGP table, an internal
IPAM export). `validate.py` only joins it; it never looks anything up.

```
python scripts/validate.py scan.json --owners owners.csv
```

This is most meaningful for the WEAK-ONLY hosts: there the network owner is a
fully independent second opinion, and that is exactly where a false positive
would hide. The join reports agreement overall and for the WEAK-ONLY subset on
its own. (Extend the coarse owner→vendor map at the top of the script for the
vendors you care about; a "MISMATCH" is a prompt to look, not proof w4f is
wrong.)

`validate.py` is a maintainer/user tool, **not** part of the passive scanner.
You run it, against your own results, so the accuracy claim is something you can
reproduce rather than take on trust.

## How `--check-origin` is tested

Every pull request runs w4f against real nginx, Apache, Caddy and HAProxy servers
in containers ([`scripts/origin_lab/`](../scripts/origin_lab/)). It checks the
state, the refusal basis and the exit codes of both gates for:

- open origins, including a page that changes on every request;
- client-certificate demands over TLS 1.3, and over TLS 1.2 with nginx;
- 403 answers, connections closed without an answer, a rejected server name, and a
  closed port;
- a different site, and an address that answers as the edge.

A second job runs a shortened form of the [CI recipe](recipes.md) through the
GitHub Action.

The lab shows that w4f reads these servers correctly. It does not show how it does
on a live site:

- **The edge is not a CDN.** It is an nginx that adds two Cloudflare-style response
  headers. There is no caching, bot challenge or published address range.
- **Not covered:** an origin behind a network allowlist or a firewall that drops
  packets, IPv6 and public DNS.

## How `--verify` is tested

Every pull request also scans containers
([`scripts/waf_lab/`](../scripts/waf_lab/)), without and with `--verify`. Six run real WAFs:
the OWASP Core Rule Set with ModSecurity on nginx and on Apache and with Coraza in Caddy,
NAXSI, BunkerWeb and Anubis. Four have none: nginx and three ordinary applications, one of
which refuses an ordinary request too.

- **Without `--verify`, only Anubis shows a sign of a WAF:** it sets a cookie on most
  answers.
- **With it**, BunkerWeb and Anubis are named, and the other four WAFs are reported as an
  unnamed filter. None of the four servers without a WAF is.
- **Known blind spots.** nginx rules model a filter that closes the connection, never
  answers, redirects, or sends its block page with status 200. w4f reports
  [none of them as a filter](output.md#what---verify-can-say), because faults and ordinary
  applications look the same.
- **Not covered:** other products, other rule settings, WAFs that answer with another
  status, and applications that refuse such a request themselves. BunkerWeb runs from its
  main image without its scheduler, and with a higher rate limit than its default.

## Known limits (read these before trusting a number)

- **Shared infrastructure is genuinely ambiguous.** A host on a cloud range
  that many vendors resell can only be placed to the cloud, not the product.
  w4f reports the layer it can prove and leaves the rest UNKNOWN by design.
- **Silent WAFs need `--verify`.** Some WAFs (AWS WAF behind CloudFront is the
  canonical case) answer normal traffic with 200 and are invisible to the
  passive scan. Absence of a passive WAF signal is **not** "no WAF" — it is
  "not observed passively". Use `--verify` where appropriate. It too can stay silent
  in front of a WAF, and [a refusal it provokes](output.md#what---verify-can-say) suggests
  that a filter exists, not that it is effective.
- **A scanner-side TLS-inspection middlebox can impersonate the edge.** w4f
  flags this (`interception`) rather than attributing the middlebox's cert to
  the target, but a cross-check from a second network vantage is the real
  defence.
- **`validate.py` reasons over w4f's own evidence.** Its consistency buckets
  tell you where attribution is thin or self-contradictory; they are not an
  external oracle. The independent check needs the ownership data *you* bring
  (`--owners`), because the tool will not fetch it for you.
