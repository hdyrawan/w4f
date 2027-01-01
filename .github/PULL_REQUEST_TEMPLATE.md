<!-- Thanks for contributing. Keep this PR focused; delete sections that don't apply. -->

## What this changes

<!-- One or two sentences. For a new/edited signature, name the product and its role
     (CDN / WAF / bot add-on / gateway / origin / middlebox). -->

## Checklist

<!-- Tick what applies. A box you can't tick honestly is a reason to ask in the PR, not to hide it. -->

- [ ] `python -m pytest` passes and `python scripts/benchmark.py` still reports **0.0%** false-positive rate.
- [ ] No **target names, host lists, scan results, or real customer hostnames** anywhere — code, tests, comments, commit messages (this repo is code-only; use `example.com` or documentation ranges `203.0.113.0/24`, `2001:db8::/32`).
- [ ] No new **hard dependency** (`cryptography` and `dnspython` stay optional; the tool must still run without them).
- [ ] Stays **passive** — no attack payloads or active WAF-triggering in the default path; the active checks (`--verify`, `--check-origin`, `--ws`, `--grpc`) stay opt-in and are not weakened or bypassed.

### For a new or edited signature

- [ ] Built from the **most specific, least-spoofable** signal available (published IP range or vendor CNAME/PTR zone > certificate > distinctive header/cookie > generic header). A random origin **cannot fake** the signal — explain why below.
- [ ] A **positive test** (it matches) **and** a **negative/look-alike test** (a close non-match that must *not* match) added under `tests/` — both are required.
- [ ] Classified by role: `deployment: origin` for where an app *runs* (a layer, never an edge rival) and `addon: true` for a bot/add-on; a CDN/WAF edge is the default. Cookie patterns are written in the case the server actually sends (or prefixed `(?i)`).
- [ ] If it adds a **netblock**: the range is vendor-published/authoritative, boundary-checked, and has **no cross-vendor overlap** (`python scripts/check_ranges.py`).

### Evidence / provenance

<!-- Why this attribution is sound. What identifies the product, strongest first.
     Cite a vendor doc or a synthetic/your-own example — NOT a third-party target host.
     If a random origin could plausibly send the same signal, say how yours rules that out. -->
