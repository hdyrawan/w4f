# AGENTS.md

Guidance for AI coding agents working in
this repo. This file is the single source of truth — do not let docs drift
from it.

## What this repo is

`w4f` is a standalone, package-agnostic **passive TLS / CDN /
WAF / edge fingerprinting** tool. It
is deliberately **app-agnostic**: no bank names, no package names, no
target-specific offsets — it scans whatever host you give it.

Research and scan results live elsewhere. This repo is the tool and its
documentation.

## Non-goals (do not add these)

- **No attack payloads.** The scanner is passive by design: DNS, one SNI TLS
  handshake, one GET. Do not add XSS/SQLi/evasion payloads or active WAF
  triggering — that changes the tool's threat profile and defeats its purpose
  (it is used against production banking endpoints where active probing is
  inappropriate).
- **No web scraping / third-party enrichment APIs** (ipinfo.io, Shodan,
  whois bulk, etc.). Everything must work offline against the target.
- **No target-specific logic.** No bank names, no host lists, no per-app
  pinning knowledge. If you find yourself hardcoding a host, stop — that
  belongs in the consuming research repo, not here.
- **This repo is CODE ONLY — never commit results or evidence.** No sweep
  output (host lists, `--json` result trees, oracle comparisons, block-page
  findings), no endpoint inventories, no bank/host names in code, comments,
  tests, docs, commit messages, tags, or release bodies. The consuming
  research repo and a private vault are where results live. If a
  sweep produced something worth keeping, put it there — never here. A
  violation in history is a `git filter-repo` purge job (see the release
  checklist verification step).
- **No license-borrowed detection code.** The vendor signature table was
  written from scratch. Do not copy detection rules verbatim from other WAF
  fingerprinting projects (several are restrictively licensed).

## Conventions

- **CLI contract:** the entry point is `w4f --target host[:port]`. The
  `--target` flag is repeatable, and `--target-json FILE` accepts a
  subdomain-enumeration export (array of `{"subdomain","ip","cloudflare"}`
  objects, array of strings, or `{subdomains:[...]}`) — each subdomain is
  scanned like a `--target`. At least one of the two is required; combine
  freely. Keep the flag names stable — other repos and docs reference them.
- **Banner:** `w4f/banner.py` embeds the Rebel figlet glyphs for "w4f"
  (patorjk taag style, x=none) with per-letter ANSI colors — w red, f blue,
  4 plain. Shown at the top of every non-quiet run; `--quiet` suppresses it.
  The glyph rows are verbatim from DOS Rebel.flf (hardblank `$` → space,
  trailing `@` endmarks stripped, all 11 rows kept) — do not "improve" the
  layout, it must match taag.
- **Testing is mandatory before a release.** `python -m pytest` runs the
  offline suite (local TLS server, no internet). The vendor
  signature table has per-regex sanity tests — when adding a vendor or
  signature, add a positive AND a negative case to `tests/`. The
  `--verify` block-page matcher tests the two field traps (title at end of
  body, localized titles). CI runs 3.10/3.11/3.12 + a no-optional-deps job.
  Adding/removing a vendor also changes the coverage listing: regenerate the
  doc with `python scripts/gen_coverage.py` (a test fails if `docs/coverage.md`
  is stale) — `w4f --list-signatures` is the same table from the CLI. Both read
  the in-memory table only and emit w4f's own signature names, never targets.
- **AWS WAF is silent to passive probes.** CloudFront + AWS WAF managed
  rules answer a normal GET with 200 and only block attack-shaped queries
  with 403 + `x-cache: Error from cloudfront` (block page "ERROR: The
  request could not be satisfied"). Passive `aws-waf` fires on the
  403+error-cache shape via the `_status` pseudo-header; `--verify` matches
  the block page. Never write "CloudFront, no WAF" without a `--verify`
  run (same trap as FortiWeb).
- **http_get follows redirects (apex → www).** The WAF often lives only on
  the www response; the apex is a redirector. Keep `max_redirects` bounded
  (5) and record the chain in `redirects`/`final_host`. Integration tests
  cover both follow and loop-stop.
- **Publishing to PyPI is a tag push.** The `publish.yml` workflow is the
  trusted publisher for hdyrawan/w4f (workflow name must stay `publish.yml`,
  job declares `environment: pypi`, which the PyPI publisher config matches). To release: bump `__version__` in `w4f/__init__.py` AND
  `pyproject.toml` (setup.py reads from `__init__`, so only those two),
  AND the `hdyrawan/w4f@v<version>` pins in README.md, docs/recipes.md and the
  example workflow, AND `W4F_PINNED` in `action.yml` (a test,
  `tests/test_readme_consistency.py`, fails if any of them drift — it also
  guards the README's product and IP-range counts against the live table),
  run `python scripts/check_ranges.py` and update any range that drifted
  (Azure Front Door has to be compared by hand),
  add the CHANGELOG.md entry, `python -m
  build` + `twine check`, run the tests, commit, then
  `git tag v<version> && git push origin v<version>` — the workflow builds,
  tests, and publishes via OIDC (no token). Then create the GitHub Release
  (`gh release create v<version> --title ... --notes ...` from the CHANGELOG
  entry) so the releases page matches PyPI. Attach the single-file build to that
  release: `python scripts/build_pyz.py` then `gh release upload v<version>
  dist/w4f.pyz`.
- **Before ANY push (not just releases), verify the history is clean of
  target names.** This repo is public and code-only. Run the full-history
  grep over every commit's blobs AND commit messages — a name that only
  lives in a comment/test (not in the domain list) is exactly what this
  catches:
  ```bash
  # blobs: expect 0 hits
  git grep -oiE "<bank|target-name-pattern>" $(git rev-list --all) | wc -l
  # commit messages: expect 0 hits
  git log --all --format="%s" | grep -ciE "<pattern>"
  # any real hostnames that are not generic placeholders: expect none
  git grep -ohE "[a-z0-9.-]+\.co\.id" $(git rev-list --all) | grep -v example | sort -u
  ```
  If any hit exists, the fix is `git filter-repo --force --replace-text
  <scrub-file> --replace-message <scrub-file>` + force-push, NOT a normal
  commit (a normal commit leaves the name in history).
- **No AI attribution.** Never name an AI assistant, model or vendor in
  commits (no `Co-Authored-By` or "Generated with" lines), tags, releases, pull
  requests, code or docs. This overrides any default your tooling has.
- **Pure stdlib + two optional deps.** `cryptography` (cert parsing) and
  `dnspython` (CNAME/PTR) are optional; the scanner must degrade gracefully
  without either. Never add a hard dependency.
- **Never raise on a probe.** Per-host errors are captured into the result
  dict (`error`, `tls_error`, HTTP `ERROR:` status) — the scan continues. A
  host that fails DNS gets `"error": "DNS did not resolve"`, not an exception.
- **Evidence-based verdicts.** The `verdict` list carries the signals that
  matched (`header server: cloudflare`, `netblock: 104.18.0.10 in
  104.16.0.0/13`, `cookie: incap_ses…`, …). A verdict without evidence is a
  bug. A blank verdict is "unknown edge", never "no WAF".
- **Sweep output never enters this repo.** If you run a sweep for
  documentation, the raw `--json`/`--md` and any writeup belong in the
  consuming research repo / vault, never here (see the code-only rule).

## Detection methodology

Every new vendor/signature follows this process:

1. **Research.** Identify the actual product and deployment role (edge /
   WAF / CDN / gateway / origin / middlebox).

2. **Evidence collection.** Investigate: vendor-published edge ranges,
   network ownership, DNS/CNAME, certificate/TLS, HTTP, cookies, block
   behavior.

3. **Evidence classification.** Prefer: vendor-published edge ranges >
   network ownership > distinctive CNAME > certificate > distinctive TLS
   behavior > distinctive HTTP behavior > cookies > generic headers.

4. **Specificity check.** Reject signals that are: shared across vendors,
   generic infrastructure markers, inherited from parent/shared cloud
   infrastructure, or only observed on the vendor's own properties without
   customer evidence.

5. **Provenance.** Record the source and verification date for strong
   signals (hostname-free, per the code-only rule).

6. **Validation.** Every promoted signal requires a positive test, a
   negative test, and a collision test where applicable.

7. **Promotion decision.**
   - PROMOTE: evidence is sufficiently specific and reproducible.
   - PASSIVE-ONLY: useful weak signal, but insufficient for strong
     attribution.
   - UNKNOWN: insufficient evidence.
   - REJECT: evidence is too generic or ambiguous.

8. **Netblock-specific gate.** A netblock may be added only when it is
   vendor-published or otherwise authoritative, represents the relevant
   edge product, is stable enough to avoid broad false coverage, is
   boundary tested, and has no cross-vendor overlap.

Adding a signature is a claim about attribution, not merely a record that
a string was observed.

## Verification methodology (passive vs --verify)

w4f has two detection modes (passive and `--verify`) and one opt-in exposure
check (`--check-origin`); keep their evidence strictly separate.

**Passive mode** (default) observes DNS / A-AAAA / CNAME / PTR / IP
ownership / TLS / cert issuer-SAN / SPKI / the normal HTTP response /
headers / cookies / redirects / passive refusal indicators. It never sends
anything but one SNI handshake and one GET.

**Verification mode (`--verify`)** sends ONE controlled probe
(`verify_block()`: a script-tag + `OR '1'='1'` query string) and matches
the response against the block-page table. It exists because some WAFs are
intentionally silent to normal traffic (AWS WAF behind CloudFront is the
canonical case) and cannot be identified passively. Use it only when:

- the WAF/signature is documented as requiring verification, or
- passive evidence is insufficient, and
- the target is appropriate for controlled verification.

Verification must stay narrowly scoped to identifying the defensive
control: no exploit payloads, no WAF-evasion logic, no destructive or
fuzz testing. Do NOT remove, weaken, or bypass `--verify`; do NOT label a
silent WAF "absent" merely because the passive scan is quiet when --verify
can establish its presence.

**Origin check (`--check-origin`)** sends one ordinary GET, with the
target's own SNI and Host, to each owner-declared origin and to a bounded
set of addresses found in the target's own DNS, plus one reference GET
through the edge and egress-control handshakes to a documentation address,
at most one for each host, origin port and IP version. An origin that is
itself the reference address is not fetched twice, and an address inside the
attributed edge's range is not contacted. Use it only on systems you are
authorised to test. It sends no payloads, follows no redirects, and never
contacts internal addresses unless the target itself is internal and the
origin was declared. Its evidence is recorded as `direct-check`, never feeds
attribution, and a refusal is reported as "from this vantage", never as
proof that the origin is locked.

**An unnamed refusal is not an attribution.** When `--verify` is refused with 403,
406 or 501, no page names a product and the ordinary request for `/` was accepted,
the result gets `request_filter`. Keep it out of `block` and out of attribution, and
never name a vendor from it: a stock 403 page looks the same whoever sent it. One
comparison can't tell a WAF from an application, so silence is the default; do not
widen the statuses without evidence. It only lifts `DIRECT` to `EDGE_UNVERIFIED`, and
such a host has no known edge (`filter_is_all_we_know()`).

**`DIRECT` means that no CDN or WAF was recognised, nothing more.** Never write that
traffic reaches the host directly, or that there is no WAF. `verify` records what the
`--verify` request showed: `block-page`, `request-filter`, `not-refused` or
`inconclusive` with a fixed reason. `not-refused` is not "no WAF". A closed
connection, a timeout, a redirect and a block page sent as 200 are not findings,
because faults and ordinary applications do the same. Run
`scripts/waf_lab/lab.py run` after changing any of this.

**Provenance is a first-class field.** Every block result carries
`source: "passive"` (a refusal page the edge handed us) or
`source: "verify"` (a page our probe provoked). Consumers must never
confuse the two, and a verified page must not silently become passive
evidence.

**Terminology:**

- **observation** — a raw fact collected (an IP, a header, a CNAME).
- **passive evidence** — an observation used for attribution.
- **verification evidence** — a provoked block/challenge response; a
  separate dimension that may be decisive for silent WAFs.
- **attribution** — the interpretation: state + primary candidate.
- **layer** — an origin component underneath a real edge (never a rival).
- **alternative** — a weaker competing EDGE candidate (a rival claim).
- **interception** — a middlebox on the SCANNER's path; never the target's
  edge.

The promotion flow therefore runs: research → collect passive evidence →
assess whether --verify is required → collect controlled verification
evidence when appropriate → classify evidence strength/provenance → check
shared infrastructure / collision risk → positive test → negative/collision
test → PROMOTE / PASSIVE-ONLY / UNKNOWN / REJECT.

**Error taxonomy (v0.1.42).** Every per-host failure keeps the readable
`error` string AND gains a stable `error_class` (`dns-nxdomain`,
`dns-noanswer`, `dns-timeout`, `conn-refused`, `tcp-timeout`,
`network-unreachable`, `tls-timeout`, `tls-handshake`, `cert`,
`http-timeout`, `redirect`, `http-protocol`, `upstream`, `other`). DNS
no-answer (apex exists but the site lives at www.*) is deliberately
distinct from NXDOMAIN. HTTP-layer failures are promoted to the error
contract (mTLS's certificate-required alert is NOT an error — it is the
`mtls` finding).

**Weak close-call rule (v0.1.42).** If the top edge candidate scores below
the ambiguity floor (30) and the second edge is within the ambiguity margin
(8), the state is UNKNOWN — never ATTRIBUTED to whichever weak candidate
happened to score a few points higher. A correct UNKNOWN beats a
low-confidence coin flip. Strong evidence still wins decisively over weak
generic evidence (netblock > cname/cert > header; origins are layers, not
rivals).

## Output safety (review hardening)

Everything from the remote host (headers, cookies, titles, cert names) is
hostile text. `sanitize_text()` strips control characters at parse time,
`_md()` escapes markdown/HTML in `--md`, and `_csv_safe()` neutralises
formula prefixes in `--csv`. Redirects to private/loopback/link-local IP
literals are refused unless the original target was itself internal. Keep
new output paths going through these.

`--header` values may be secrets, and a server may echo them. Match, attribute and
judge the response exactly as received, or the flag changes verdicts. Filter with
`RequestHeaders.clean()` only what is stored or shown, before it is cut short, and
never put unfiltered remote text into the result, not even for a moment: an exception
would leave it there. A new request takes its `User-Agent` and extra headers from
`request_headers.request_lines()`. A redirected host gets them only if
`request_headers.may_receive()` allows it and its certificate verified; do not widen
that to names beside the scanned one. A redirect elsewhere that carries a value is
not followed and sets `redirect_stopped`. `--header` exists to identify an authorised
tester. Do not let it set anything that could get a request past a WAF, and do not
document it as if it could.

## Known traps (kept for the next reader)

1. **`getaddrinfo` canonical-name fallback** must use `info[3]` (canonname),
   not `info[0]` (the address-family enum). The enum crashes
   `" ".join(cname)` with `expected str instance, AddressFamily found` and the
   whole host is reported as failed.
   It must ALSO pass `flags=socket.AI_CANONNAME`: without that flag `info[3]` is
   always `""`, so degraded (no-dnspython) mode collects NO CNAME at all and
   every CNAME signature is silently disabled. With it, getaddrinfo follows the
   chain and returns the final canonical name (`www.prophaze.com` ->
   `ddospro.kubewaf.com`). `.rstrip(".")` the result as cross-resolver trailing-
   dot insurance (glibc adds none; match the dnspython path at line ~201), and
   the matcher normalises (`cnames = " ".join(c.rstrip(".") ...)`) as defence in
   depth against a `(?:\s|$)`-anchored rule missing a dotted value. Fixed v0.14.1.
   Caveat: the two modes are not byte-identical. The dnspython path collects the
   FIRST CNAME hop AND the A/AAAA answer's FINAL `canonical_name` (v0.37.0 — a
   multi-hop vanity chain like `www.bbc.com -> www.bbc.com.pri.bbc.com ->
   bbc.map.fastly.net` otherwise hides the vendor suffix living at the final hop,
   which the `CNAME`-record query alone never follows); `AI_CANONNAME` (degraded
   mode) returns only the FINAL canonical name. So a signature on the FINAL
   vendor-owned domain works in BOTH modes (every current delegation signature does,
   so key on the final domain), a signature on the FIRST hop works under dnspython
   but is a degraded-mode false negative, and a signature on a MIDDLE hop (neither
   first nor final) is collected by neither — never a false positive in any case.
2. **h2 vs HTTP/1.1.** If the first handshake negotiates ALPN `h2`, sending an
   HTTP/1.1 request on that same socket gets a binary HTTP/2 frame back (reads
   as garbage). Do the GET over a **separate http/1.1-only ALPN connection**.
3. **TLS 1.3 mTLS.** The server asks for the client certificate AFTER the
   handshake, so the `certificate required` alert lands on the first app
   data, not in the handshake. Check the GET error too, not just the connect.
4. **Don't mislabel AWS.** `aws-s3` must match `s3…amazonaws.com` CNAMEs only;
   an EC2-style PTR (`ec2-….compute.amazonaws.com`) is `aws-ec2`, an origin.
   Load balancer addresses carry the same PTR, so it never proves `aws-elb`;
   that needs the `elb.amazonaws.com` CNAME or the `server: awselb` header.
   A broad `amazonaws.com` PTR rule mislabels every EC2 host as S3.
5. **Multiple `Set-Cookie` headers.** Header parsing must collect cookies into
   a list (`set-cookie-list`), not overwrite — WAF signatures often live in
   the second cookie.
6. **The HTTP layer lives under `result['tls']['http']`, not the top level.**
   `probe_one` stores the whole TLS dict; a `fingerprint()` that reads
   `result.get('http')` silently disables ALL header/cookie matching while
   DNS/cert/netblock verdicts still work — so hosts behind cookie-only
   vendors (F5 BIG-IP ASM's `TS<hex>` JavaScript-challenge cookie) report
   "unknown edge" and look WAF-free. This bug shipped once and made a whole
   fleet look unprotected. F5 detection needs the `TS[a-fA-F0-9]{6,12}=`
   cookie (6–12 hex chars; shorter patterns miss the 10-char builds).
7. **A TLS-inspection middlebox on the SCANNER's path can impersonate the
   target's edge.** A sweep found two unrelated hosts in different countries
   returning a byte-identical 403 whose certificate was issued by
   `O=Fortinet, OU=Certificate Authority, CN=FG<appliance-serial>` — an
   egress appliance re-signing the connection and refusing to proxy because
   the upstream cert had expired. The obvious "fix" (adding `cert: fortinet`
   to the fortiweb signature) would have fingerprinted *our own network* on
   every host scanned from behind that box. Two consequences: (a) never
   attribute a cert issued by an inspection CA to the target — that is what
   `detect_interception()` / the `interception` field is for, and it warns
   that **the reported SPKI pin is the middlebox's, not the host's**, which
   silently breaks the tool's headline output; (b) an identical response
   across unrelated targets is the tell that the box is local, not remote.
8. **`match_block_page()` is only status-safe under `--verify`.** It was
   written for a response where a block is already presumed, so some rules
   match things a healthy host also sends — the Imperva rule keys on the
   `incap_ses` cookie, which Imperva sets on *every* response. Calling it on
   the passive GET regardless of status reported eleven healthy
   Imperva-fronted hosts (200/301/302) as serving a block page. The passive
   path must gate on a refusal status (`status_is_blocking`) before matching.
9. **Keep the signature table ahead of the research, not behind it.**
   An EdgeOne-fronted host reported "unknown edge" through v0.1.1 even
   though the consuming research had already documented the Tencent EdgeOne
   edge (`eo-log-uuid`/`eo-cache-status` headers, `eo.dnse4.com` CNAME).
   When a sweep verdict contradicts an existing endpoint write-up, that is a
   tool gap to fix, not evidence to trust. Added v0.1.2.
10. **A CDN's "published edge ranges" are NOT its complete serving set.**
    The `ranges_complete` signature flag (cloudflare, fastly, aws-cloudfront)
    arms the range-mismatch calibration: a match a complete-ranges vendor's own
    network does not support cannot carry a confident attribution. The trap is
    assuming the vendor serves ONLY from its published list. It does not —
    Cloudflare BYOIP lets a customer announce its own IP range through
    Cloudflare, and Fastly serves some partners (e.g. GitHub Pages) from the
    partner's own range. A passive sweep caught v0.10.0 reporting
    `CDN-UNVERIFIED` for both: genuine edges on IPs outside the published list.
    The fix (v0.10.3): a real edge on an uncommon IP still answers with the
    vendor's DISTINCTIVE operational header (`cf-ray`, `x-served-by`,
    `x-amz-cf-id`), which a lazily-set `Server:` string does not — so the
    calibration fires ONLY on a match resting on the generic `server` header
    alone (no distinctive header, no cookie). Two lessons: never treat a
    published range list as exhaustive of where a CDN serves, and a code review
    cannot catch this class of error — only a sweep against real traffic can,
    so validate an attribution/calibration change against a live diverse sweep
    (results stay OUT of this repo) before trusting it.
    (v0.17.0) HTTPS-RR ipv4hint/ipv6hint are deliberately NOT fed into
    netblock matching at all. A hint is host-published text that is neither the
    address the client connected to nor any less spoofable than the `server`
    header, so letting it carry netblock weight would manufacture cross-vendor
    edge candidates AND let a hint satisfy `in_vendor_range`, silencing this
    very calibration. Hints stay a pure observation; only the ECH public_name
    (a vetted edge identity, via the dedicated `ech` field) earns attribution
    weight from the HTTPS RR.
11. **A bot-management vendor is an ADD-ON, not a rival to the CDN edge.**
    `role_of()` maps every `deployment: cloud` vendor to the `edge` role, so a
    bot-manager (datadome, perimeterx, kasada, …) competes for "the edge" with
    the real CDN. Behind a MAJOR CDN this is harmless — the CDN wins on netblock
    (30) vs the bot header (7). But when BOTH rest on a header only, they fall
    within the ambiguity margin, and the weak-close-call rule
    (`AMBIGUITY_FLOOR`/`AMBIGUITY_MARGIN`) returns UNKNOWN — hiding a real
    two-part stack (CDN edge + bot add-on). A sweep caught `azion.com` this way:
    `datadome` (bot, 10 = header+cookie) and `azion` (CDN, 7 = header) both
    matched, 10−7 ≤ margin and both below the floor, result UNKNOWN. That
    specific host was first resolved by adding Azion's own delegation CNAME
    (v0.13.0, score 20 > 10), but the GENERAL class — any header-only CDN plus a
    bot-manager — still tied to UNKNOWN. FIXED v0.15.0 with an `addon` treatment:
    an `addon: true` flag on every bot signature (validated as bool); `_candidate`
    carries it (with a `VENDORS` fallback like `role_of`); and `attribute()`
    excludes add-ons from `all_edges` so they never tie-block an edge, routes them
    to `related` (the existing "add-ons of the edge" section — NOT `layers`, which
    is origin role and would re-introduce the origin/edge conflation
    `_split_related` prevents), and lets the strongest add-on be PRIMARY only when
    no edge matched (a DataDome-only host still attributes to datadome, and an
    add-on outranks a bare origin). Reusing `related` rather than a new `addons`
    field kept the headline-output surface untouched — the add-on renders in the
    verbose RELATED section like any other. Every bot+edge host now attributes the
    edge with the bot as an add-on; validated regression-free across every sweep.
12. **A backend is an ORIGIN; tagging it `deployment: cloud` makes it a rival
    EDGE that masks the real one.** `role_of()` maps every `deployment: cloud`
    vendor to the `edge` role. Object storage (aws-s3) and PaaS app hosting
    (azure-app-service) are where the app LIVES, not what fronts it — yet both
    shipped as `cloud`. The cost is not just a wrong role: a weak backend "edge"
    (S3's `server: AmazonS3`, App Service's `ARRAffinity` cookie) TIES the real
    edge below the ambiguity floor, so a CloudFront/Cloudflare/F5-fronted host
    whose distinctive operational header (`x-amz-cf-id`, `cf-ray`) scores only 7
    is dragged to UNKNOWN by the weak-close-call rule. A live sweep surfaced 19
    such false-UNKNOWNs (plus 29 App Service hosts mislabelled `edge`). Fixed
    v0.18.0 by setting both to `deployment: origin`. Lesson: classify by what the
    product IS (origin/edge/add-on), and remember a mislabelled origin does not
    just carry the wrong role — it actively suppresses the correct edge. NOTE: do NOT
    "fix" this by weighting distinctive operational headers above a settable
    `server:` string. A follow-up sweep confirmed the origin reclassification
    captured the ENTIRE real gap (0 single-distinctive-header false-UNKNOWNs
    remain). The only UNKNOWN/AMBIGUOUS hosts still carrying a distinctive header
    carry TWO OR MORE CDNs' distinctive headers at once (CloudFront+Fastly,
    Akamai+Fastly, Cloudflare+CloudFront+Netlify, …) — genuine multi-CDN /
    migration ambiguity where UNKNOWN/AMBIGUOUS is the HONEST verdict. Inflating
    a header weight there would only force a confident wrong winner over real
    ambiguity, the exact failure the weak-close-call rule prevents.
13. **Cookie matching is case-SENSITIVE; header matching is NOT.** `fingerprint()`
    matches header values with `re.search(hre, val, re.I)` but cookies with a bare
    `re.search(cre, cval)` — no `re.I`. So a cookie rule whose literal case does not
    match the case the server actually sends silently matches NOTHING (a trap-#6
    "ships but never fires"), while the DNS/cert/header verdicts still work, so the
    host just looks WAF-free. This shipped TWICE: `airlock`'s `^al_sess=` (lowercase)
    missed the real `AL_SESS-S`/`AL_SESS_IXOP-S` cookies (v0.20.0), and `f5`'s
    `^bigipserver`/`^F5_` missed the canonical mixed-case `BIGipServer<pool>` and
    lowercase `f5_cspm` (v0.21.0) — the latter is exactly the "whole fleet looks
    unprotected" failure. FIX a case bug by prefixing the pattern with `(?i)`
    (`(?i)^bigipserver`), NOT by flipping cookie matching case-insensitive
    engine-wide: a whole-corpus audit showed f5 was the ONLY real-world case bug,
    and `^TS[a-fA-F0-9]{6,12}=` (f5) is DELIBERATELY case-sensitive (bare `ts…=` is a
    common non-F5 cookie), so a global `re.I` would loosen it in an unaudited way.
    No clean auto-lint exists — a legitimately case-sensitive uppercase pattern
    (`^MRHSession`, `^TS…`) is indistinguishable from a bug by shape alone — so the
    guard is: when you add or edit a cookie rule, write the literal in the case the
    server sends, or prefix `(?i)`; a lowercase rule for a mixed-case cookie is the
    bug.
14. **A `(?:[a-z0-9-]+\.)*` subdomain prefix before a fixed suffix is a ReDoS AND
    redundant.** Signature regexes run over text the REMOTE host controls (its
    CNAME chain, its reverse-DNS zone, its header/cookie values), and a hostile
    target can return many long records — so a pattern that backtracks
    catastrophically hangs the scan, the exact threat w4f faces. Seven CNAME/PTR
    rules carried `(?:^|[\s.])(?:[a-z0-9-]+\.)*SUFFIX(?:\s|$)`; a crafted
    `a.a.a.…` input drove akamai's to ~500ms (× the ~160-vendor table × N records = a hang).
    The prefix group is ALSO pure dead weight for `re.search`: the `(?:^|[\s.])`
    left-anchor already matches the dot right before SUFFIX, so `foo.bar.SUFFIX`
    matches without it (verified: 0 match-set changes across a 9.6k-hostname
    corpus, worst case 500ms→0.4ms). Write a delegation suffix as
    `(?:^|[\s.])SUFFIX(?:\s|$)` — never prepend `(?:[a-z0-9-]+\.)*`. (Python 3.10
    has no atomic/possessive groups to make it safe, and bounding it `{0,16}`
    would change the match set; removal is the fix.) `tests/test_regex_redos.py`
    stress-tests every signature regex and fails if one exceeds 50ms, so a
    reintroduction is caught in CI. A bounded `(?:…)?` (optional single label) is
    fine — it cannot backtrack — but is equally redundant, so prefer omitting it.
15. **The `http2` signal kind ships INERT — never populate it from a desk, only
    from a live collision-validated sweep.** w4f passively captures the server's
    HTTP/2 SETTINGS fingerprint for free during the handshake
    (`result['tls']['http2']['fingerprint']`, a numeric-only string like
    `1:4096,3:100|<window>|<frame-order>`) and the matcher supports an `http2`
    signature key (weight 7, a corroborator OUTSIDE `HARD_CATEGORIES` — it never
    outweighs netblock/cert/cname/ptr), but NO vendor ships an `http2` rule and a
    guard test (`test_http2_signal.py::test_no_real_vendor_ships_http2_yet`) keeps
    the table empty. This is deliberate: a stack fingerprint COLLIDES across every
    vendor fronting the same nginx/Envoy/Go build, so a guessed per-vendor value
    is a cross-vendor false positive waiting to happen. To promote one: collect
    real fingerprints from a live diverse `--json` sweep (the field is already in
    `--json`), confirm the value is distinctive to ONE edge and does not collide
    (traps #10/#12 — the two-distinctive-CDN tie it exists to break is exactly
    where a shared stack would mislead), set the final weight and decide whether it
    may tip the weak-close-call rule, then add positive/negative/collision tests.
    Keep the sweep data OUT of this repo (code-only rule). The fingerprint is
    numeric-only, so the matcher's bare `re.search` (no `re.I`) is correct and NOT
    a trap-#13 case bug — but if the capture format ever gains letters, revisit.

16. **After a redirect, HTTP evidence belongs to another host.** `http_get` follows
    apex -> www, but the address, certificate and PTR are the apex's. Exposure once
    ignored `evidence_split`: in a live sweep EVERY `ORIGIN_EXPOSED` verdict was an
    apex on cloud hosting that redirected to a CDN-fronted `www`. A block page from
    the redirect target could also yield a false PROTECTED. Any rule that compares
    HTTP evidence with an address must check `_http_from_elsewhere()` first, and
    `_split_related` must not let a redirect target's `server` header name the edge.
    `--verify` follows no redirects, so its page does belong to the scanned host.

17. **A CDN's per-request headers show the CDN was NOT bypassed.** `cf-ray` or
    `x-vercel-id` on a cloud-hosting address once read `ORIGIN_EXPOSED`. The live
    cases were chains: a cloud load balancer passing requests to the CDN. A direct hit
    on an origin does not carry them. Only a fixed label (`server:`, `x-powered-by:`) or a
    certificate for another host, on a raw origin, supports the claim (`_handled_by()` in `exposure.py`).

## Verification

```bash
python3 -m w4f --target example.com            # smoke test
python3 -m w4f --target example.com --no-http  # DNS+TLS only
python3 -m py_compile w4f/*.py                 # syntax
```
