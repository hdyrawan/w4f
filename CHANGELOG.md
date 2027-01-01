# Changelog

All notable changes to **w4f** — passive TLS / CDN / WAF / edge
fingerprinting. Versions are semver; a `v*` tag push triggers the
trusted-publisher release to PyPI (a version-bump commit alone does not
publish — see AGENTS.md).

## [Unreleased]

### Changed
- **`DIRECT` no longer claims that traffic reaches the host directly.** w4f can't know
  that: a WAF may stay silent. `exposure.reason` now says that no CDN or WAF was recognised,
  and whether `--verify` looked for one. The state, exit codes and gates are unchanged.
- The container labs pull their images from Amazon ECR Public and GitHub instead of Docker
  Hub, with the same digests.

### Added
- **`verify` records what the `--verify` request showed:** `block-page`, `request-filter`,
  `not-refused`, or `inconclusive` with the reason. The reports show the last two, which used
  to look as if `--verify` had not run. `not-refused` does not mean that there is no WAF.
- Metric `w4f_verify`, hosts by outcome.
- The WAF lab also covers NAXSI, Coraza, Anubis, three ordinary applications, and models
  of refusals that `--verify` can't recognise.

## [0.40.0] — 2027-01-01

`--verify` now reports a WAF that it cannot name.

### Added
- **`--verify` reports a filter it cannot name.** ModSecurity with the OWASP Core Rule Set
  refuses the `--verify` request with the web server's ordinary 403 page, and w4f used to
  say nothing. If the request gets 403, 406 or 501 and an ordinary request for `/` is
  accepted, the result now has `request_filter`, and `DIRECT` becomes `EDGE_UNVERIFIED`.
  It names no product and does not say how well the filter works.
- SARIF rule `w4f/request-filter` and metric `w4f_request_filter`.
- A container lab, `scripts/waf_lab/`, checks `--verify` against the OWASP Core Rule Set
  on nginx and Apache, and against BunkerWeb, on every pull request.

### Changed
- `--csv` has a new last column, `request_filter`. It is empty unless `--verify` found an
  unnamed filter.

With `--baseline`, use `--verify` in both runs or in neither. A filter that is no longer
seen counts as a regression.

## [0.39.0] — 2027-01-01

Fewer false alarms on ordinary sites, and a way for testers to identify themselves.

### Added
- **`--header "Name: value"`** adds a header to every HTTP request, for testing
  programmes that require one. It is repeatable. `--header @FILE` reads headers from
  a file, which keeps a secret out of the process list and CI logs. In Python, pass
  `headers` to `fingerprint_host()`.
  - Well-known headers that would change the measurement or claim another source are
    refused.
  - After a redirect, only the `www.` form and subdomains of the scanned host receive
    it, and only with a valid certificate.
  - If a server repeats a value, it is hidden in the output when w4f recognises it.
    Hiding it changes no verdict. A redirect to another host whose address contains a
    value is not followed, and the result says so. Results list the names, in `request_headers`.

### Changed
- **A CDN that handled the request is no longer called bypassed.** A host on cloud
  hosting whose response carried a CDN's own request headers or cookies, such as
  `cf-ray`, read `ORIGIN_EXPOSED`. Those headers show the request went through the
  CDN, usually behind a cloud load balancer. It now reads `EDGE_UNVERIFIED`. A fixed
  label such as `server: cloudflare` on such an address still reads `ORIGIN_EXPOSED`.
- **`--origins` reports fewer, better leads.** It skips hosts where no edge was
  recognised, and siblings that only share the scanned host's own address, unless that
  address sits beside one of the edge's.

### Fixed
- **`--baseline` no longer alerts when a host merely answers again.** A host that timed
  out last time without showing an edge, and now reads `DIRECT`, was counted as a
  regression (exit 3). It can still count if a sibling is protected.
- The monitoring recipe keeps the last good record of a host that errored. Before, one
  timeout could erase the fact that the host had been protected.

Found by scanning popular public sites twice and checking every alert.

## [0.38.1] — 2027-01-01

Fixes false `ORIGIN_EXPOSED` results for hosts that redirect to another host.

### Added
- A container lab, `scripts/origin_lab/`, checks `--check-origin` against real
  nginx, Apache, Caddy and HAProxy servers on every pull request.
- The origin recipe in `docs/recipes.md` shows the GitHub Action route.

### Fixed
- **A redirect to another host no longer decides this host's result.** When
  `example.com` redirected to a `www` behind a CDN, w4f held the CDN's headers from
  `www` against the address of `example.com`. Found by a passive scan of public sites.
  - The host could read `ORIGIN_EXPOSED`. It now reads `EDGE_UNVERIFIED`.
  - A block page from `www` could make it `PROTECTED`. It no longer counts, unless
    `--verify` provoked it on the host itself. `block.host` names the host that sent it.
  - A host on Cloudflare addresses that redirected to a site on Vercel was named
    `vercel`. It is now `cloudflare`. A Netlify apex on AWS Global Accelerator that
    redirects elsewhere is now named after the accelerator, with `netlify` as related.
  - `--check-origin` could report such a host as bypassing an edge it does not have.
- Markdown reports called every block page a `--verify` result, passive ones included.

The first `--baseline` run after upgrading can report these corrections as changes,
or as a regression where a false `PROTECTED` is withdrawn.

## [0.38.0] — 2027-01-01

Adds an opt-in check that an origin refuses requests that skip its CDN or WAF.
It was tested against local servers only, not yet against a live origin behind a
real CDN. Try it on your own site before you let it gate a pipeline. Default scans
stay passive.

### Added
- **`--check-origin`: test whether an origin serves your site without its edge.**
  Opt-in and active, for systems you are authorised to test. It sends one ordinary
  GET to each origin declared with `--known-origin HOST=ADDR` or
  `--known-origins FILE`, and to a few suspect addresses from the target's own
  DNS, then compares the answers with the one through the edge. Each address is
  recorded as `serves-site`, `refused`, `unreachable`, `edge`, `unproven` or
  `skipped`, with its evidence. `serves-site` turns a `PROTECTED` or
  `EDGE_UNVERIFIED` host into `ORIGIN_EXPOSED`. No payloads, no redirects
  followed, and no internal addresses unless the target itself is internal.
- **`--fail-on origin-confirmed` and `origin-unlocked`.** The second fails unless
  every declared origin was shown to refuse or be unreachable, missing results
  included. Both need `--check-origin`; without it, naming them exits 2.
- SARIF rules `w4f/origin-confirmed` and `w4f/origin-unproven`, the metric
  `w4f_origin_checks`, and `--baseline` tracking for each checked address.

### Changed
- `--csv` has a new last column, `origin_check`. It is empty unless
  `--check-origin` ran; earlier columns keep their positions.

### Fixed
- **The redirect guard missed some internal addresses:** IPv6 forms that carry an
  internal IPv4 address (6to4), the old site-local range `fec0::/10`, and the cloud
  host service at `168.63.129.16`. Its answer also no longer depends on the Python
  version. IPv6 forms that carry a public IPv4 address (NAT64, 6to4,
  Teredo, and the old `::a.b.c.d` form) are now allowed on every
  version; some refused them before.
- `docs/output.md` named the regression metric `w4f_regressions_total`. It is
  `w4f_regressions`.

## [0.37.0] — 2027-01-01

Hardening + correctness bundle: a ReDoS class and a Trojan-Source fix,
raw-wire-parser and attribution-engine robustness (systematic fuzzing),
CI/diff fail-closed behaviour, follow-up correctness fixes closing cases that
still reproduced after 0.36.0 (pin evidence, unconfirmed-edge states,
origin-range bypasses, the redirect DNS guard), and HTTP/2-fingerprint plumbing.
Validated against the full offline suite (benchmark 100% state / 100% vendor /
100% exposure / 0% FP). Bundled as one release.

> **Two detection-calibration changes passed their required live-sweep gate.**
> The carrier-confirmed PROTECTED fix AND the "unconfirmed edge is no longer
> DIRECT" recalibration (DIRECT → EDGE_UNVERIFIED / ORIGIN_EXPOSED) are, per
> AGENTS.md trap #10, calibration changes that a code review cannot validate —
> they were verified against a live diverse passive sweep before release: the
> platform-on-carrier hosts flipped EDGE_UNVERIFIED → PROTECTED as intended and
> NO host moved to a *less*-exposed state than it truly warrants. (Sweep inputs
> and results stay out of this repo per the code-only rule.)

### Removed
- **`naxsi` signature (dead rule).** It keyed on `server: naxsi` and
  `x-data-origin: naxsi`, but NAXSI emits neither — verified against its source:
  `x-data-origin` occurs nowhere in the tree, NAXSI writes no client response
  headers, and nothing sets `Server: naxsi`. Its block is an nginx *internal*
  redirect to an admin-themed page (the docs recommend marking it `internal` to
  prevent WAF pre-detection), so NAXSI has no distinctive default artifact on a
  passive GET and is not passively detectable by w4f's model. The rule therefore
  never fired on a real deployment (zero false positives, but also zero true
  positives — it overstated coverage), and its markers are not primary-sourced.
  Removed rather than left as dead weight; no honest passive replacement exists.
- **`wordfence`'s phantom `server: wf[_-]?waf` header leg** (the signature
  itself stays — only the dead leg is dropped). Wordfence is a PHP WordPress
  plugin / `auto_prepend_file` firewall that runs inside the web server and
  never sets the `Server` response header (verified: no `header('Server:…')` in
  its source; its block sets only 403 + Content-Type + Cache-Control +
  Retry-After, and `wf-waf` is only the internal library directory path, never a
  header value). The leg could not fire; Wordfence remains detected by its real
  artifact, the `wordfence`-branded block body (refusal-status-gated, trap #8).
  Found by a table-wide audit for naxsi-style dead rules — the only other
  high-confidence phantom; the rest of the header/cookie rules verified sound.

### Added
- **BunkerWeb (`bunkerweb`).** The nginx-based self-hosted reverse-proxy WAF
  (ModSecurity + OWASP CRS default-on; on-prem class), added from scratch from
  the vendor's own v1.6.20 source. It deliberately STRIPS its own identifiers on
  healthy responses (`REMOVE_HEADERS` defaults to `Server X-Powered-By …`;
  random session-cookie name), so it has no passive header/cookie tell — the
  identity is on its default block/challenge page, which a default install
  serves on a 403 (`INTERCEPTED_ERROR_CODES` default includes 403). A `--verify`
  block rule keys on two brand-unique tracking strings (`utm_source=bwerror`,
  `utm_source=bwantibot`), NOT the bare word "bunkerweb" — so a page merely
  naming the product does not false-positive (collision test included).
  Evaluated open-appsec (Check Point OSS WAF — real but opt-in `x-chkp-csrf-token`
  cookie, silent `response-code-only` by default, and the cookie is shared with
  commercial CloudGuard AppSec → deferred, attribution-ambiguous/low-yield) and
  Coraza (OWASP ModSecurity successor — REJECTED: an in-process library whose
  `deny` returns a bare 403 with no brand header/body/cookie, OpenRASP precedent).
- **Janusec Application Gateway (`janusec`).** The self-hosted Go reverse-proxy
  WAF / 5-Second-Shield / OAuth gateway (same on-prem class as `anubis`), added
  from scratch from the vendor's own v1.6.1 source — three brand-distinctive,
  collision-free markers: a passive header (`X-Powered-By` rewritten to the
  literal `Janusec`), a passive cookie (`janusec-token`, the shield/OAuth
  session — not the generic admin `sessionid`), and a `--verify` block-page
  string ("by Janusec Application Gateway"). Positive/negative/collision tests
  for all three. Evaluated NexusGuard and Grey Wizard alongside — both REJECTED
  (NexusGuard's only markers are tool-sourced/unverified and its netblock isn't
  a stable vendor-published list; Grey Wizard's vendor site is gone and the
  product appears defunct, so no primary source and nothing live to validate).
- **SonicWall remote-access edge (`sonicwall`).** SMA/SRA appliances and the
  SonicOS firewall SSL-VPN "Virtual Office" portal are the target's own on-prem
  gateway (same class as `netscaler`) and advertise the brand in their HTTP
  Server banner (`SonicWALL SSL-VPN Web Server` / `SonicWALL`). Header-class
  rule, weak weight, zero collision risk — the `sonicwall` token appears in no
  other vendor banner or generic marker, so it can only false-*negative* (a
  hardened appliance stripping the banner → "unknown edge"), never mislabel a
  host. Basis is documentary (the appliance's own `SERVER_SOFTWARE`, from
  Rapid7's CVE-2021-20038 teardown, + historical Shodan/WhatWeb corroboration);
  confirm the current-firmware on-wire banner against a live host before the
  release tag. Evaluated alongside WatchGuard Firebox and WebKnight (AQTRONIX
  IIS WAF) — both REJECTED: WatchGuard documents no distinctive non-generic
  marker (self-signed cert with admin-set CN; fully customizable portal), and
  WebKnight's only passive signal is generic `Microsoft-IIS` (already the `iis`
  origin) while its distinctive `Server: WebKnight/` + status `999` rest solely
  on other tools' detection logic (fails the primary-source gate; `999` also
  collides with generic bot-blocks).

### Security
- **CNAME/PTR were not sanitized at ingest — control/ANSI bytes could reach the
  terminal.** Every other remote-controlled field (headers, cookies, cert names,
  `<title>`) passed through `sanitize_text` at parse, but the DNS-delegation fields
  did not. dnspython presentation-escapes its records, but the stdlib resolver
  fallbacks w4f also uses — `getaddrinfo(AI_CANONNAME)` for CNAME and
  `gethostbyaddr` for PTR (degraded no-dnspython mode) — hand back the C string
  verbatim, so a hostile authoritative/reverse zone could smuggle ANSI escapes into
  the operator's terminal (the terminal formatters render cname/ptr unescaped,
  trusting ingest). `resolve()` now sanitizes cname/ptr/ptr_by_ip once before
  returning, covering every ingest path. Found by an output-safety hunt; regression-
  tested on the stdlib path.
- **ReDoS in seven delegation regexes.** CNAME/PTR rules (akamai, chinacache,
  volcengine, jiasule, knownsec, netease, tencent-edgeone) used a
  `(?:[a-z0-9-]+\.)*` subdomain prefix that backtracks catastrophically on
  crafted CNAME/PTR text a hostile target controls (~500 ms on one input,
  ×158 vendors = a scan hang). The prefix is redundant for `re.search` — removed,
  proven match-set-identical across a 9.6k-hostname corpus. `test_regex_redos.py`
  now stress-tests every signature and block-page regex and fails above 50 ms.
- **Trojan-Source in certificate fields.** `sanitize_text` stripped only C0/C1
  controls, so Unicode bidi overrides / zero-width characters in a cert
  subject/issuer/SAN reached the terminal, `--md` and `--html`, letting a hostile
  cert reorder how its name renders (CVE-2021-42574 class). They are now dropped.

### Fixed
- **Degraded-mode (no-dnspython) IP-literal target collected no reverse DNS.** For
  `--target <IP>` without dnspython, the IP-literal branch returned before the
  `gethostbyaddr` fallback, so every PTR origin signature (`aws-ec2`, `ovh`, `hetzner`,
  `linode`, `vultr`, …) was silently off — even though a *hostname* resolving to the
  same IP did get a PTR, so the two input forms diverged. The branch now reverse-
  resolves in both modes (echo-the-IP reverse zones still rejected), and — closing a
  second gap from the same early return — routes its PTR through the shared
  `sanitize_text` pass, so a hostile reverse zone's control/ANSI bytes can no longer
  reach the terminal via an IP-literal target. The `ValueError` catch is now scoped to
  the IP-literal parse alone. Found by a DNS-resolver hunt; regression-tested in both
  modes.
- **The default dnspython path missed a vendor CNAME at a later hop of a multi-hop
  chain.** `resolve(host, "CNAME")` returns only the FIRST hop, so a multi-hop vanity
  chain hid the vendor suffix that lives at the final hop — `www.bbc.com →
  www.bbc.com.pri.bbc.com → bbc.map.fastly.net` and `www.gov.uk → …govuk.service.gov.uk
  → www-gov-uk.map.fastly.net` both lost their Fastly CNAME on the default (deps-
  installed) path, which the degraded `AI_CANONNAME` path caught — the reverse of the
  gap trap #1 documents. `resolve()` now also records the A/AAAA answer's
  `canonical_name` (that final name), keeping both hops available to the matcher; it is
  identical to the first hop for a single-hop host, so nothing is duplicated. A safe-
  direction fix (it only adds genuine delegation evidence), live-validated by an A/B
  across a diverse host set: the previously-missed vendor CNAME now appears
  (bbc/gov.uk → fastly, aws.amazon.com → cloudfront, docker → pantheon) with **zero**
  attribution regressions. Matters most for a vendor whose edge IP is outside its
  published range (BYOIP/partner), where the CNAME is the only signal. Found by the
  same DNS hunt; regression-tested.
- **Three target-input file-parser defects (untrusted recon-export handling).** The
  `--target-json` / `--target-file` / `--target-csv` loaders take files from other
  tools (subfinder, amass, httpx), so a malformed or hostile file must fail cleanly,
  never crash. (1) A `--target-csv` containing a NUL byte or an oversize field made
  `csv.reader` raise `csv.Error`, which is neither `OSError` nor `ValueError`, so it
  escaped the loader-dispatch handler as a raw traceback; (2) a pathologically nested
  `--target-json` raised `RecursionError` (a `RuntimeError`), likewise escaping — both
  now caught, turned into a clean one-line usage error + exit 2. (3) A UTF-8 BOM
  (common in Windows-exported files) silently *dropped the first valid target*: the
  loaders opened with `utf-8`, so the BOM glued to the first token, and since U+FEFF is
  neither whitespace nor a control char the validator passed the corrupted host
  through — the real host #1 was never scanned, with zero diagnostic. The loaders now
  open with `utf-8-sig` (so a BOM-prefixed export also parses instead of erroring), and
  `_host_from_token` strips a leading BOM to cover the stdin pipeline path too. Found
  by a target-input hunt; each regression-tested (the other malformed shapes, port
  edge cases, and de-dup were verified already robust).
- **Trap #8 survived on the `--verify` path: a healthy host could be booked as a
  provoked block (false PROTECTED).** The passive block-page matcher is gated on a
  refusal status (`status_is_blocking`), but `verify_block()` matched the probe
  response with no such gate — and two block rules key on a marker the vendor emits
  on *every* response, not on block-page content: Imperva's `incap_ses` cookie and
  Wordfence's `wordfence` asset string (present in the asset URLs of any WordPress
  site running it). So a host that passed the `--verify` probe with a healthy 200
  was recorded as `block {source: verify, confidence: 95}` → exposure `PROTECTED`
  with "a WAF filtered this host", a fabricated active-filtering claim and exactly
  the passive-vs-verify provenance confusion the contract forbids. Fix: a per-rule
  `needs_block_status` flag marks such always-present markers, and `match_block_page`
  counts them as a block only when the status is a refusal — so a 200 passthrough no
  longer matches, while a real 403 Incapsula/Wordfence block still does (the cookie
  rule also catches the Incapsula 403 page whose body says "Incapsula", which the
  case-sensitive rule-61 body token misses), and a genuinely-200 block page
  (SecureSphere, keyed on block-specific body text) is left unflagged and still
  matches. Found by a block-matcher hunt; regression-tested (healthy-200 → no block,
  refusal-status → block, 200 block page unchanged).
- **Four over-broad signatures that produced false positives** (found by an
  adversarial specificity audit, each verified through the live matcher):
  `tencent-edgeone` keyed a CNAME on the bare label `edgeone.<anything>` — not a
  Tencent-owned domain — so `edgeone.<customer-domain>` got a confident HARD-category
  (cname) attribution; `aws-s3` presence-matched `x-amz-request-id`, a header every
  S3-API-compatible store (MinIO, Spaces, Wasabi, Ceph) returns, mislabelling them
  AWS S3; `jd-cloud` matched the whole registrable domain `qianxun.com` instead of
  its documented `*.gslb.qianxun.com`; `sakura` matched any `*.sakura.ne.jp` (the
  general rental-hosting zone, an origin) rather than the `gslb*` CDN edge, tagging
  a plain origin as the Sakura edge (trap #12). Each kept its real positive and
  gained a negative/collision test. Benchmark unchanged (0% FP).
- **A `--verify` block page is now honoured when the edge is AMBIGUOUS.** The
  exposure state machine reconciled a demonstrated (non-interception) block page to
  PROTECTED in its ERROR and UNKNOWN branches, but the AMBIGUOUS branch (two tied
  edge candidates, vendor=None) returned EDGE_UNVERIFIED without consulting it — so
  an identical block page read PROTECTED under UNKNOWN yet EDGE_UNVERIFIED under
  AMBIGUOUS. The vendor that served its own refusal page is the inline edge, which
  also resolves the ambiguity; it now reports PROTECTED consistently. Safe direction
  (it only ever under-reported protection, never a false PROTECTED). Found by an
  adversarial logic-bug hunt of the verdict engine; regression-tested.
- **`final_host` named an un-probed hop when a redirect chain hit the cap.** If the
  loop exhausted `max_redirects` while the last response was still a 3xx, `cur_host`
  had already advanced to the hop it pointed at (but never fetched), so `final_host`
  named a host whose headers were never read — while `report.py` captions it "headers
  above are from here" and the attribution engine feeds it as the `http_host`. It now
  records the host actually probed. Not an SSRF leak (the internal-redirect guard runs
  before the advance and was verified sound against the full bypass-vector set); found
  by an SSRF/redirect-guard hunt; regression-tested.
- **Repeated response headers were last-wins, silently dropping a vendor marker.**
  The HTTP parser collected only `Set-Cookie` as a list; every other repeated header
  overwrote (last line wins). But `Via`/`X-Cache`/`Cache-Status` are append-per-hop,
  so a Google-Cloud/CloudFront/etc. host behind another proxy — `Via: 1.1 google`
  then `Via: 1.1 varnish` — lost the vendor's own line and went undetected (a silent
  false negative; `via` is a signal for 10 vendors, `x-cache` for 3). Repeated headers
  are now combined by comma per RFC 7230 §3.2.2 (Set-Cookie still excepted, stays a
  list) — the form these vendors' regexes already expect. Found by a matching-engine
  hunt; regression-tested.
- **Platform-hosted sites confirmed by their carrier edge are PROTECTED, not
  "spoofable"** *(staged — requires live validation before release; see note
  above)*. A platform that carries a `server:` header (Netlify, Vercel,
  GitHub-Pages) stays the primary vendor while its real carrier edge
  (AWS Global Accelerator, Fastly) is demoted to `related` with HARD netblock
  evidence. Exposure now uses that evidence: when the platform's own range can't
  place the IP but a carrier it `runs_on` is netblock-confirmed on the resolved
  address, the host is PROTECTED. Strictly gated (carrier must be an edge role,
  not an add-on; netblock-authoritative, not header; and in the platform's
  declared `runs_on`) so a spoofed header, an out-of-range IP, or an origin
  cloud never confers a false PROTECTED.
- **A non-covering certificate no longer masks an exposed origin.** A cert that
  does not cover the scanned host (`cert_mismatch`) was counted as HARD evidence
  and suppressed `ORIGIN_EXPOSED`; it is now excluded from the HARD basis (a
  *covering* cert keeps its weight, so a BYOIP edge is still protected).
- **Bare-LF HTTP responses are parsed.** A response terminated with `\n\n`
  instead of `\r\n\r\n` (RFC 7230 §3.5; some appliances/embedded WAFs) lost every
  header, cookie and title and fingerprinted as "unknown edge" — a silent
  false-negative. CRLF and bare-LF now parse identically.
- **`--baseline` fails closed on a malformed baseline.** A baseline that is a list
  of wrong-shaped dicts raised a traceback (exit 1, which CI reads as "a host
  errored") instead of a clean result; the diff is now total.
- **Address-family gap is named honestly.** An IPv6-only host behind a vendor that
  publishes only IPv4 ranges said the vendor "has no published ranges" (false); it
  now says "publishes no IPv6 ranges". Verdict unchanged.
- **Degraded mode (no `dnspython`) collects PTR** via a `socket.gethostbyaddr`
  fallback, restoring the raw-origin PTR detectors and the origin-PTR exposure
  heuristic that were silently disabled.
- **Delegation anchoring tightened.** imperva/akamai/tencent-edgeone PTR anchored
  to their verified domains (`incapdns.net` / `akamaitechnologies.com` /
  `dnseN.com`); the unverifiable tencent `tcdn` CNAME alternative dropped;
  aws-s3 CNAME anchored and its region-less form fixed; netscaler `ns_` Server
  match stops substring-matching `dns_`.
- **One host's interpretation error no longer aborts a concurrent sweep.**
  `attribute()`/exposure are guarded so a failure degrades that one host instead
  of raising out of `probe_one`.
- **Smaller:** throttle backoff now recognises reason-phrase-less `429/503`;
  `_status` parse accepts a reason-phrase-less `403`; `--md` escapes markdown
  link/image injection; `_csv_safe` catches a whitespace-prefixed formula; a
  `:`-only header line and a hostile HTTPS-RR hint list are both bounded.
- **The unverified-pin warning no longer trusts the issuer's name** *(follow-up to
  the 0.36.0 bug batch)*. It passed any issuer containing a public CA's name, so a
  "Cloudflare" inspection gateway was missed, and it warned about real public CAs
  absent from the list. It now reads the certificate: public leaves embed CT
  timestamps or a CA/Browser Forum policy. Names remain only as a fallback when
  those marks are unreadable. A re-signed certificate also no longer counts as
  evidence for an edge vendor. The caveat now reaches HTML and SARIF too.
- **Unconfirmed edge evidence is no longer reported as `DIRECT`** *(follow-up;
  live-sweep-gated — see note above)*. A CDN header the vendor's ranges contradict,
  or a tie between weak candidates, said "no CDN/WAF edge recognised". It is now
  `EDGE_UNVERIFIED`, or `ORIGIN_EXPOSED` when the address is a raw origin.
- **Origin-cloud origins are detected as bypasses** *(follow-up)*. An origin
  provider's published ranges were counted as *edge* ranges, which hid an
  origin left in DNS next to the CDN.
- **Redirect guard closed against DNS tricks** *(follow-up)*. The address is now
  checked as it is dialled (rebinding), the target can no longer disarm the guard
  with an extra internal A record, and shared address space (`100.64.0.0/10`)
  counts as internal.

### Added
- **New vendor: `anubis` (TecharoHQ "web AI firewall").** The self-hosted
  proof-of-work anti-AI-scraper reverse proxy, a gap the incumbent detectors are
  only now filling. Two vendor-unique passive markers, so collision risk is near
  zero: a cookie whose name begins `techaro.lol-anubis` (status-independent), and
  the deny/challenge page served under the fixed `/.within.website/x/cmd/anubis/`
  asset path plus a "running Anubis version" line (block-page / `--verify`).
  Modelled `on-prem` (cf. chaitin-safeline). The `X-Anubis-*` headers are
  deliberately unused — Anubis sets them on the UPSTREAM request, not the client
  response. Written from scratch from the Anubis source and a live deny page;
  offline positive/negative tests cover both markers. (No netblock claim.)
- **HTTP/2 SETTINGS fingerprint as a signal kind (plumbing only).** w4f already
  captures the server's passive h2 SETTINGS fingerprint for free during the
  handshake (`result['tls']['http2']['fingerprint']`) and prints it, but never
  fed it into attribution. The matcher now supports an `http2` signal kind (schema
  key, weight, category, matcher branch) so a vendor rule can key on it — a
  corroborator/tie-breaker that never outweighs hard evidence (netblock/cert/
  cname/ptr), aimed at the two-distinctive-CDN ambiguity in AGENTS.md trap #12.
  **No vendor ships an `http2` rule yet:** the per-vendor fingerprint table and
  the final weight require a live diverse sweep to calibrate (traps #10/#12), so
  this change is inert until that lands — a guard test asserts the table stays
  empty. (A malformed h2 observation is handled without raising.)
- **`--baseline` surfaces `improved` exposure moves (calibration-validation aid).**
  A regression is a host that LOST protection (the page / exit 3). The diff now
  also reports the opposite direction — a host whose exposure moved to a
  *more-protected* state (`DIRECT → PROTECTED`) — as `improved`: never a page and
  it does not change the exit code, but it is the exact review list when
  validating a detection-calibration change (a host softened without justification
  is a false-safe). The console header shows `N improved (verify)`, each line is
  tagged, and `diff_results()` returns the count. This is the native tool for the
  two gated calibration changes' validation protocol above.
- **`--list-signatures` — enumerate the detection table (no scan, no network).**
  w4f ships 158 signatures but offered no way to see them: the only answer to
  "does it detect my stack?" was reading source. The flag prints every product,
  its role (edge / add-on / origin) and the signals that carry it, as a greppable
  table (`w4f --list-signatures | grep -i cloudflare`) or `--list-signatures json`
  for a machine-readable coverage table. Reads the in-memory table only — no
  probe, emits w4f's own signature names (not targets/results). A drift test keeps
  the listing complete and in step with the live table.
- **Generated coverage page (`docs/coverage.md`).** The same table as an indexable
  doc — every product grouped by role (edge / add-on / origin) with its signals —
  so "does w4f detect X?" is answerable (and search-indexable) without a scan.
  Built by `scripts/gen_coverage.py` from the live table and guarded by a
  freshness test, so it cannot drift from the signatures. Linked from the README.
- **Dockerfile.** A container build for zero-Python-setup use (`docker build -t w4f
  . && docker run --rm w4f --target example.com`). Multi-stage on `python:3.12-slim`,
  ships the full extra (cryptography + dnspython) for the complete signal set, runs
  as a non-root user, ~226 MB. Build-verified (`--version`, `--list-signatures`,
  both optional deps importable, non-root).

### Internal
- **The output fuzzer now covers the `--html` report (XSS lock).** The seeded
  formatter fuzz exercised every serializer except `html_doc` — the one an operator
  opens in a browser, where an escaping gap is stored XSS. An audit confirmed the
  HTML path escapes every host-controlled field correctly (`html.escape(quote=True)`,
  no `href`/`src`/`script`/CSS context), but it was guarded only by a fixed-input
  test. The fuzz loop now renders `html_doc` on each hostile result and asserts no
  payload tag-open (`<script>alert(1)`, `<img … onerror`, an attribute breakout)
  survives unescaped — a defeated-escaping check confirms the markers bite. Found by
  an output-safety hunt (HTML/SARIF/metrics otherwise verified sound).
- **No redundant second GET to an mTLS endpoint.** The GET validates the chain
  first and retries once unverified on a certificate error (a bank's untrusted root
  is still worth its headers). But `certificate required` is the server demanding a
  *client* cert (mTLS, trap #3); the unverified retry hits the identical
  post-handshake alert and collects nothing, so it was a wasted second connection to
  a sensitive endpoint. The retry policy is now an explicit, unit-tested helper
  (`_should_retry_unverified`) that skips the client-cert-required case — exactly one
  GET to an mTLS host, and mTLS is still detected from that one status. Found by a
  TLS-handshake hunt (traps #2/#3 otherwise verified sound).
- **The signature loader now rejects an uppercase header key.** A rule keyed on
  `X-Cache` (or a `requires` header name) would load cleanly and then match nothing,
  because the parser lowercases every header name — the trap-#13 "ships but never
  fires" class, for header names. No shipped signature was affected (all 159 already
  use lowercase keys); this guards future contributors. Found by a matching-engine hunt.
- **Azure Front Door ranges refreshed to the current published form.** The
  "check by hand" release step was run against `ServiceTags_Public_20261221`:
  coverage was already current, but Microsoft had re-subnetted 5 blocks (e.g.
  `150.171.104.0/21` → `/22`+`/24`+`/24`+`/23`), so those were updated to the
  published sub-blocks. IP coverage is mathematically identical (verified by
  collapse), 0 cross-vendor overlap, `microsoft.com` still attributes via
  netblock. The verification date is recorded in the signature's comment.
- `AGENTS.md` trap #14 documents the delegation-regex ReDoS pattern and the rule
  against reintroducing it; trap #15 documents the `http2` signal kind's
  inert-until-live-calibrated contract.
- **Systematic fuzz guards** for the "never raise on a probe" contract: seeded
  mutation fuzzers over the wire parsers, the attribution engine, and the output
  formatters (crash- and CSV/JSON/SARIF-injection-safe), run in CI.
- **Signature-table integrity guards:** `runs_on` referential integrity,
  `requires`-gate well-formedness, and carrier/origin range separation (so a
  future origin-range signature can't silently downgrade a carrier-fronted host).
- PyPI keywords broadened (waf-detection, cdn-detection, reconnaissance,
  pentesting, bug-bounty, osint) for discoverability.

## [0.36.0] — 2026-12-31

User-reported bug batch (reproduced): correctness + CI-gating + SSRF hardening.
Bundled as one release.

### Fixed
- **Unlisted TLS-inspection gateways no longer yield a silently-wrong SPKI pin.**
  Interception was only detected against a fixed vendor list, so a corporate or
  container gateway whose CA is not on it re-signed every site, the chain
  verified locally, and w4f handed back the gateway's pin as the host's with no
  warning. A new generic check (`pin_trust_warning`) flags a verified chain whose
  leaf issuer is not a recognized public CA as an `UNVERIFIED-PIN` caveat ("the
  SPKI pin may belong to a middlebox — verify the issuer"). It is a soft caveat,
  not an interception verdict: it never changes the vendor attribution (a
  transparent proxy still forwards the real site's headers), only warns the
  pin/cert are unverifiable against a public trust anchor. Self-signed/unverified
  chains and known inspection vendors are handled by their existing paths.
- **Unrelated IP targets were grouped as siblings.** `104.18.0.1` and `45.33.0.1`
  shared a group key ("0.1") because the registrable-domain fallback took the last
  two labels, so one being PROTECTED marked the other INCONSISTENT in an IP-list
  scan. An IP literal is now always its own group.
- **A host with no CNAME was reported as its own CNAME.** `getaddrinfo` echoes the
  query name as the canonical name when there is no alias (`example.org` ->
  `example.org`); that self-echo is now dropped (a differing canonical name is still
  kept as a real alias).
- **Display: an 8-character triage label (`EXPOSURE`) butted against its value**
  ("EXPOSUREPROTECTED"); a separator is now guaranteed.
- **Errored hosts no longer reported as DIRECT exposure.** A refused connection,
  timeout, or TLS/HTTP failure produced "traffic reaches the host directly" —
  but the host never answered. Errored hosts (any `error`/`error_class`) are now
  UNKNOWN with a "host did not respond" reason. This also stops a transient
  timeout from flipping a host's exposure and manufacturing a false
  `--baseline` regression. (mTLS is not an error — the certificate-required
  finding is unaffected.)
- **Redirect SSRF guard bypassed by lenient IPv4 literals.** `https://127.1/`,
  decimal `https://2130706433/`, hex and octal forms all connect to loopback via
  `inet_aton` but the strict `ipaddress` parser rejected them, so the
  internal-redirect refusal let them through. The guard now parses through the
  same lenient path and additionally resolves a redirect hostname to check its
  addresses (an internal-pointing name is the same hole).
- **`--baseline` failed open.** A missing file, invalid JSON, or wrong-shape
  (non-array) baseline printed a warning (or nothing) and exited 0 — a CI
  regression gate that silently never ran. An unusable baseline is now a usage
  error (exit 2), failing closed.
- **`--fail-on origin-exposed` missed the mixed-A-record bypass.** A host
  PROTECTED on its edge IP but leaving a raw origin in the same A-record
  (`exposure.origin_candidates`, flagged critical in reports) did not trip the
  gate. It now does.
- **Action `soft-fail` hid a misconfigured gate.** `soft-fail: true` swallowed
  every non-zero exit including a usage error (exit 2: a mistyped `--fail-on`
  condition, an unusable `--baseline`). It now suppresses only finding codes
  (1/3/4); a usage error always fails. The example workflow's re-assert fails on
  exit 2 as well as 4.
- **New origin vendors were not wired into bypass detection.** Contabo
  (`contaboserver.net`), Scaleway (`scw.cloud`), Leaseweb (`leaseweb.com`) and
  legacy Vultr (`choopa.net`) were identified as origins but absent from the
  exposure engine's origin-PTR set, so an A-record bypass through them was
  missed. Added, with a parity test that forces every origin-deployment vendor's
  real PTR to stay covered.
- **Six delegation patterns still matched lookalike substrings** (the v0.35.0
  anchoring pass missed them): `aliyun`, `kakao`, `pepyaka`, `baidu-bfe`,
  `google-cloud-run`, `aws-app-runner`. Anchored to a domain-suffix boundary;
  real prefix-glued vendor domains (Aliyun `alikunlun.com`/`.net`) still match.
- **Ambiguous exposure reason read "None has no published ranges."** An AMBIGUOUS
  attribution (no single vendor) now reports EDGE_UNVERIFIED naming the tied
  candidates.

### Changed
- The Action bakes its own version (`W4F_PINNED`) so pinning the action tag
  (`uses: hdyrawan/w4f@vX.Y.Z`) installs w4f `==X.Y.Z` by default instead of
  latest PyPI; override with the `version` input. Guarded by the consistency test.

## [0.35.0] — 2026-12-31

### Changed
- **Delegation signals (CNAME/PTR) hardened against substring false-positives.** A
  field-by-field audit found ~40 CNAME/PTR patterns matched their vendor domain as a
  bare substring, so a host whose delegation name merely *contained* the vendor string
  was misattributed (`notcloudfront.net`/`cloudfront.net.evil.com` → aws-cloudfront,
  `stoneedgeonetwork.com` → tencent-edgeone, `incapdns.evil.com` → imperva, mid-word
  PTRs → akamai). Every affected pattern is now anchored to a proper domain-suffix
  boundary. Independently reviewed: 0 false negatives across 90 real delegation names
  (akamai `-staging`, CloudFront edge PTRs, the shared Tencent `dnsv1.com.cn`, the
  google-gfe requires-gate all still attribute); new 26-case regression suite.

### Fixed
- **`aws-waf` AWSALB cookie case (trap #13).** The ALB stickiness cookie pattern was
  lowercase but the real cookies are uppercase (`AWSALB`/`AWSALBCORS`/`AWSALBAPP`), so
  cookie matching (case-sensitive) never fired it. Now `(?i)`-matched; still gated
  behind the WAF/CloudFront requirement, so no false positive from a bare ALB cookie.

### Added
- A pull-request template encoding the contribution checklist (tests + benchmark,
  code-only rule, passive/no-hard-dep invariants, the signature-evidence discipline).

## [0.34.1] — 2026-12-31

### Added
- **More hosting-provider origin coverage: `vultr`, `scaleway`.** Matched by each
  vendor's own default reverse-DNS zone (Vultr `*.vultrusercontent.com` + legacy
  `*.choopa.net`; Scaleway `*.scw.cloud`) — unspoofable by a non-tenant, custom PTR
  is a miss not a false positive. Both `deployment: origin`, live-validated. (IBM
  Cloud and DigitalOcean were evaluated and SKIPPED: no documented vendor-owned PTR
  pattern and no usable published netblock — insufficient passive evidence.)
- **And `contabo`, `leaseweb`.** Same method — Contabo `*.contaboserver.net`,
  Leaseweb `*.leaseweb.com` (where set; many Leaseweb IPs carry no PTR, so partial
  but specific coverage). Both `deployment: origin`, live-validated.

## [0.34.0] — 2026-12-31

### Added
- **Oracle Cloud Infrastructure (`oracle-cloud`) origin coverage.** A host hosted
  directly on OCI used to report no origin, while an AWS/GCP host did. Added OCI's
  authoritative published netblock (`public_ip_ranges.json`, 868 collapsed CIDRs,
  0 cross-vendor overlap, kept fresh by `scripts/check_ranges.py`). OCI assigns no
  automatic PTR and no distinctive header, so the netblock is the sole signal;
  classified `deployment: origin` (a layer, never an edge rival), so it marks a
  directly-reachable OCI origin without masking a real edge.
- **Hosting-provider origin coverage: `ovh`, `hetzner`, `linode`.** Three major
  hosts were absent, so a host sitting directly on them reported no origin. Each is
  matched by its vendor-owned DEFAULT reverse-DNS zone (OVH `*.ovh.net`, Hetzner
  `*.your-server.de`, Linode `*.ip.linodeusercontent.com` / `*.members.linode.com`)
  — the reverse zone is controlled by the IP's owner, so the PTR is unspoofable by a
  non-tenant (a custom PTR is a miss, never a false positive). All `deployment:
  origin`; `linode` is distinct from the `akamai` edge (Akamai's IaaS, not its CDN).

## [0.33.2] — 2026-12-31

### Fixed
- **`--csv` no longer aborts on a NUL byte.** A NUL (`\x00`) in any cell — a
  user-supplied target, or a server field that slipped past parse-time sanitising —
  is unescapable by the stdlib csv writer in every quoting mode (`need to escape,
  but no escapechar set`) and used to abort the ENTIRE CSV document for the sweep.
  `_csv_safe` now strips control characters (via `sanitize_text`) before writing.
  Found by a hostile-input stress battery through the real scan→report pipeline.

## [0.33.1] — 2026-12-31

### Fixed
- **JD Cloud (`jd-cloud`) attribution.** A live sweep found `www.jdcloud.com`
  reported UNKNOWN: the rule keyed only on the `jcloud-cdn.com` / `qianxun.com`
  CNAMEs and missed JD Cloud's load-balancer CNAME (`jcloudlb.com`), its
  `Server: Jdcloud-FE` front end, and `x-jdcloud-requestid` — a service-generated
  response header a caller cannot forge. Added all three (JD Cloud is a
  customer-facing public cloud, so it clears the customer-evidence bar).

## [0.33.0] — 2026-12-31

### Fixed
- **Google edge (GFE) attribution — gstatic and Google's static front end no
  longer read as `UNKNOWN`.** A live sweep surfaced a host served from
  `142.251.0.0/16` with `server: sffe` (Google Static Front End) and no PTR
  reported UNKNOWN: `google-gfe` required a `gws|gfe|esf` server string OR a
  `1e100.net` PTR, and a Google Trust Services cert alone is correctly too weak
  (GTS is a public CA). Three changes close it, strongest-evidence-first:
  - `google-gfe` now carries Google's **authoritative published edge netblock** —
    `goog.json` MINUS `cloud.json` (Google's documented way to isolate its own
    services from Google Cloud *customer* ranges), kept fresh by
    `scripts/check_ranges.py`. A customer VM (a `cloud.json` range,
    `*.bc.googleusercontent.com`) is therefore excluded and stays `google-cloud`
    (an origin), never the GFE edge — 0 cross-vendor overlap.
  - `sffe` added to the Google server-string set, and being inside the published
    range now satisfies the attribution gate (unspoofable, the strongest signal).
  - test fixtures that used `8.8.8.8` as a "neutral" IP now use `45.33.0.1`:
    8.8.8.8 is Google Public DNS and is (correctly) inside the new range.

## [0.32.1] — 2026-12-31

### Changed
- **Richer passive HTTP/2 fingerprint (`result.tls.http2`).** The h2 preface
  observation added in 0.32.0 now also records `frame_order` (the frame-type
  sequence the server sends) and `window_update` (the connection-level WINDOW_UPDATE
  increment), and the `fingerprint` string becomes the Akamai-style
  `<settings>|<window_update>|<frames>` in the server's own order — all three parts
  a server h2 fingerprint keys on, which discriminate between edges far better than
  the SETTINGS values alone. Still a passive observation (read-only, no extra
  request), still not used for attribution. Parser-only change (the capture is
  unchanged); re-fuzzed over 200k+ inputs with the frame walk bounded to 32 frames.

### Added
- **`--verbose` now shows the passive HTTP/2 fingerprint** (an `h2 fp` line under
  the host's TLS details), so the signal is discoverable interactively, not only in
  `--json`.

## [0.32.0] — 2026-12-31

### Added
- **Passive HTTP/2 SETTINGS observation (`result.tls.http2`).** When a host
  negotiates HTTP/2, w4f now reads the SETTINGS frame the server sends unprompted
  as its connection preface (RFC 7540 §3.5) and records it as `settings` (the
  named parameters) plus a compact `fingerprint` string. Different edges send
  characteristically different SETTINGS, so this is a new passive server-side
  signal — captured on the h2 connection the scan already opens, with **no extra
  request and no bytes sent** (read-only). It is an OBSERVATION only, not yet used
  for attribution (promoting it needs a corpus of known-edge fingerprints).
  - Non-disruptive by construction and independently core-safety reviewed: the
    read runs after cert/ALPN collection, on a short (0.75s) bounded timeout, on
    the handshake socket that is closed before the separate HTTP/1.1 GET — so it
    can't affect the GET or mTLS detection (which happens on that separate
    connection). The parser was fuzzed (300k+ inputs, no exceptions) and the whole
    capture is guarded: any failure simply leaves `http2` absent. Captured on both
    the verified and unverified-cert paths.

## [0.31.0] — 2026-12-31

### Added
- **Two new vendors (150 total), from a disciplined coverage-gap analysis — both
  passive, specific, and non-colliding:**
  - **aws-apigateway** (gateway). AWS API Gateway stamps a service-generated,
    caller-un-overridable extended-request-id header on every response:
    `x-amz-apigw-id` (REST APIs) or `apigw-requestid` (HTTP APIs); the `apigw-*`
    / `x-amz-*` header prefixes are reserved, so neither can be forged via
    response mapping. Deliberately NOT keyed on `x-amzn-RequestId` (a client can
    override it and it is shared with Lambda and other AWS services).
    `deployment: origin` on purpose: API Gateway fronts the app's own
    Lambda/microservice back end, so an edge-optimized API behind CloudFront
    attributes the CloudFront edge with API Gateway as a *layer* — a weak
    header-only match can't tie the real edge down to UNKNOWN (trap #12).
  - **section** (cdn/edge). Section (section.io / CloudFlow) copies its
    per-request `section-io-id` into the response, so the header marks a
    Section-fronted host on an ordinary GET. Keyed on `section-io-id` only (the
    richer `section-*` debug headers require a `section-debug` request header, so
    they are not passive).
  - Each ships a positive, a negative (e.g. a bare `x-amzn-RequestId` must not
    attribute API Gateway), and — for API Gateway — a collision/layer test.
    Sources recorded in the signature files; verified 2026-12-31.

## [0.30.5] — 2026-12-31

### Added
- **GitHub Action (`action.yml`) — a one-line CI entry point.** Wraps a scan,
  writes SARIF for GitHub code scanning, and gates the job with `--fail-on`.
  Takes `target` (one host per line) / `target-json` / `target-file`, passes
  extra flags through `args`, and exposes `sarif-file` and `exit-code` outputs;
  a `soft-fail` input keeps the SARIF uploadable even when the gate trips.
  Inputs are bound through `env:` and read as `"$VAR"`, so a hostile `target`
  value (backticks, `$(...)`) is passed to w4f as data, never run as a shell
  command — a committed test locks in that injection-safety property. A full
  runnable example (scan → SARIF upload → scheduled sweep) ships in
  `.github/workflows/w4f-example.yml`, and the README gains a "Continuous
  integration" section. Use it as `hdyrawan/w4f@v0.30.5`.

### Fixed
- `--baseline` now matches hosts **case-insensitively**. A hostname is
  case-insensitive in DNS and w4f does not lowercase a bare `--target` host, so
  a target list re-cased between the baseline and the current run
  (`D.Example:443` vs `d.example:443` — the same host) showed as removed + added
  and a real `PROTECTED → ORIGIN_EXPOSED` regression on it was **missed** — the
  dangerous direction for a monitoring gate. Keyed on the lowercased hostport
  now, while still displaying the real one; genuine added/removed hosts are
  unaffected.

## [0.30.4] — 2026-12-31

### Fixed
- **Robustness hardening from a systematic adversarial review of the render,
  loader, and baseline-diff surfaces — "malformed data must fail loudly or
  degrade, never crash."** None of these is reachable from a normal live scan
  (they guard public functions against hand-crafted / reloaded / cross-version /
  extension-authored data), but they complete the "never raise at render time"
  contract the v0.30.2 cert fix began:
  - Renderers no longer crash on a malformed result: a non-string `http.status`
    (a bare `200`) crashed the **default** summary table and the verbose block
    via `str.startswith`; a non-numeric `days_remaining` still crashed `fmt_block`
    and the markdown block (the v0.30.2 guard reached only SARIF); a non-string
    `ips` element crashed `--csv`; a verdict entry missing `vendor`/`evidence`
    crashed the markdown and verdict renderers. All coerce/guard now; a real
    expiry still renders as a clean integer. Output-safety (CSV formula, markdown,
    HTML, SARIF, control-char) guards were all verified intact.
  - The signature loader now validates block `priority` (must be `int`) and the
    element types of `body`/`body_any`/`head` (must be strings). A non-int
    `priority` made the matcher's whole-table sort raise and disabled block-page
    detection for **every** vendor (the entire `--verify` + passive-refusal path);
    a non-string marker crashed the match. Latent today (no shipped signature
    sets `priority`), but the documented `W4F_SIGNATURES` extension path made it
    an author trap — now a clear load-time error, like every sibling field.
  - `--baseline` no longer crashes on a `None`-named origin candidate in a
    malformed/old baseline (mixed with a real name, `sorted()` raised and broke
    the regression gate).

## [0.30.3] — 2026-12-31

### Fixed
- **A malformed port in a redirect or a target URL no longer crashes the run.**
  `urlsplit(...).port` is a property that raises `ValueError` on an out-of-range
  (`:99999`) or non-numeric (`:abc`) port. Two paths read it directly, bypassing
  the `valid_port`/`split_hostport` guards used elsewhere: (1) the redirect-
  following loop in `http_get` — a hostile or misconfigured `Location: https://
  host:99999/` escaped `http_get` (whose contract is "never raises"), which
  mislabelled a *successful* TLS handshake as a TLS failure and silently disabled
  all HTTP header/cookie fingerprinting for the host (the "looks unprotected"
  failure, reachable by a crafted redirect); (2) `_host_from_token`, shared by
  stdin and `--target-file` — a single bad-port URL line aborted the entire run
  at parse time. Both now read the port guarded: a malformed redirect port stops
  redirect-following and keeps the current response; a malformed target URL is
  passed through so target validation rejects it loudly. Found by an adversarial
  scanner review and a sibling audit; regression tests on both paths.

## [0.30.2] — 2026-12-31

### Fixed
- **A WAF-protected host no longer reads UNKNOWN because its distinctive
  evidence lived on a `product_of` child.** The range-mismatch calibration
  (which reports UNKNOWN when a complete-ranges CDN is claimed only by a generic
  `Server:` header on an IP outside its published ranges) is computed per-vendor,
  and `_split_related` hides a product_of child (`cloudflare-waf` under
  `cloudflare`, `fastly-waf` under `fastly`). So when the distinctive marker lived
  on the child (`cf-waf-rule-id`, `cf-mitigated`, `__cf_bm` — unique to Cloudflare,
  never generic), a real Cloudflare-WAF edge on a BYOIP address was reported
  UNKNOWN / `header_mismatch` and looked unprotected. The calibration now sees the
  child: a present, non-contradicted product_of child confirms the edge (its
  markers are distinctive by construction), exactly the operational evidence
  trap #10 says disarms the calibration. A bare `Server:` header with no
  distinctive evidence anywhere still correctly reads UNKNOWN. Found by an
  adversarial engine review; 4 regression tests + a benchmark case.
- **Certificate rendering no longer crashes on a non-numeric `days_remaining`.**
  `cert_health()` compared `days_remaining` to 0 with no numeric guard and the
  SARIF cert message took `abs()` of it, so a reloaded or cross-version result
  carrying a non-numeric value raised `TypeError` at render time (reachable
  through the report fallback that recomputes cert health, and the SARIF export).
  Both now coerce/guard the value — a numeric string like `"45"` still yields a
  real verdict; a non-numeric value or NaN/Inf reads as unknown and drops the day
  count — upholding the module's "never raise at render time" contract that
  `cert_weak_crypto` already honours for `key_size`.

### Changed
- Signature-table audit hygiene (no detection change): removed a subsumed akamai
  `ak_bmsc`/`E3D` cookie rule and a redundant `96.7.0.0/16` netblock (already
  inside `96.6.0.0/15`), populated `attribution["layers"]` on the weak-close
  UNKNOWN return (origin layers were dropped from that output path), and added
  permanent regression guards against cross-vendor netblock overlap and
  request-direction header signatures.

## [0.30.1] — 2026-12-31

### Fixed
- **`--fail-on` no longer passes a cert gate silently when `cryptography` is
  absent.** Without the `cryptography` package (the `w4f[full]` extra),
  certificates are not parsed, so `cert-expired`/`cert-expiring`/`cert-weak`
  could never match — a plain `pip install w4f` + `--fail-on cert-expired` would
  exit 0 against an expired certificate, a dangerous false pass for a CI gate.
  w4f now **warns** when a cert condition is gated without `cryptography`, and
  **errors (exit 2)** when the gate consists only of such conditions (a wholly
  unevaluable gate is as unsafe as an empty one). Conditions that do not need
  `cryptography` are unaffected. Found by smoke-testing the published package in
  a clean environment.

## [0.30.0] — 2026-12-31

### Added
- **`--fail-on COND[,COND...]` for CI gating.** w4f otherwise exits 0 whatever
  it finds; `--fail-on` makes a chosen security finding fail the run with a
  dedicated **exit 4**, so a pipeline can break on it without parsing the JSON.
  Conditions read fields the scan already collected (no new probe):
  `origin-exposed`, `cert-expired`, `cert-expiring`, `cert-weak`, `block`,
  `mtls`, `interception`, `unknown-edge`, `ambiguous`, or `any`. `error` is not
  a condition — an errored host already forces exit 1. When set and matched,
  exit 4 takes precedence over 1/3, and a one-line `fail-on:` summary is printed
  to stderr. See docs/output.md.

## [0.29.0] — 2026-12-31

### Added
- **OCI WAF detection hardened.** The `zenedge` signature (the engine behind
  Oracle Cloud Infrastructure WAF) now also matches the documented
  `X-Cdn: Served-By-Zenedge` response value, not only `X-Zen-Fury` — defense in
  depth if an operator strips one (Oracle ships a support note on removing these
  headers). `X-Cdn` is a generic header name shared with other CDNs, so it is
  gated on its distinctive value (a collision test guards against mislabelling
  another CDN's `X-Cdn`). The third documented header, `Zen-Host: ZENEDGE`, is
  deliberately NOT matched: Oracle adds it to the request forwarded to the
  origin, not the client response, so it never appears in anything w4f observes.

### Changed
- **`--workers` default raised from 8 to 20** for faster fleet sweeps. Thread
  creation is lazy, so a higher cap costs nothing on a small scan (a 3-host run
  still spawns 3 threads) while roughly 2.5×-ing throughput on a large one. This
  changes no evidence or attribution: each host still receives exactly one TLS
  handshake and one GET, so the extra concurrency is not per-target load. The
  default is still unpaced (`--delay 0`); for a large single-domain sweep lower
  `--workers` or set `--delay` to pace per domain, and raise `--workers` for a
  diverse fleet.

## [0.28.0] — 2026-12-31

### Fixed
- `--target-json`: a `null` or non-string `subdomain`/`host`/`name` value in a
  subdomain-enumeration export is now skipped instead of being coerced to a
  scanned host (a `null` field previously became the host `none`, and a numeric
  value became its digits). Valid entries alongside the bad ones are unaffected.
- An invalid port in a target (e.g. `host:99999`, `host:abc`, `host:0`, or a
  bracketed `[v6]:99999`) is now dropped with a clear message instead of being
  silently scanned on 443 or carried through out of range. Port parsing is also
  crash-safe: a port of exotic digit text (a Unicode superscript, or a digit
  string past CPython's 4300-char `int()` limit) that `str.isdigit()` accepts
  but `int()` rejects previously raised an uncaught `ValueError` that aborted
  the whole run; it is now rejected cleanly. Valid ports, a bare trailing colon,
  and IPv6 literals are unaffected.

### Added (tooling/docs)
- `scripts/validate.py`: an offline attribution cross-check for a w4f `--json`
  scan — buckets edge attributions into strong-backed / WEAK-ONLY (spoofable
  evidence only) / CONFLICT (strong evidence names another vendor), and
  optionally joins a user-supplied `ip,owner` file for an independent second
  opinion. Makes no network calls and contacts no third-party service.
- `docs/accuracy.md`: what the benchmark does and doesn't claim, and how to
  reproduce the field-accuracy check on your own authorised data.

## [0.27.0] — 2026-12-31

### Added
- **Passive weak-cryptography observation (`cert_weak`).** The sibling of
  `cert_health`: w4f already parsed each certificate's signature algorithm and
  public-key size from its single handshake; it now surfaces a **deprecated
  signature hash** (SHA-1, MD5/MD4/MD2) or an **undersized key** (RSA/DSA below
  2048 bits, EC below 256 — NIST SP 800-131A / CA-Browser Forum baselines) as a
  first-class finding. `cert_weak` is a list of short reasons (e.g.
  `["deprecated signature (SHA1)", "undersized RSA key (1024-bit)"]`), set only
  when the cert is not sound. Surfaced in the console block, the summary-table
  NOTES column (`CERT-WEAK`), `--md`, a new trailing `--csv` column, the HTML
  report (tag + summary card + risk sort), and `--sarif`
  (`w4f/cert-weak-crypto`, warning). Matching is conservative — SHA-256/384/512
  never collide with the SHA-1 token, EdDSA keys (reported as 0-bit) are never
  flagged, and an unnamed/dotted-OID signature or an unknown key type is left
  unflagged rather than risk a false accusation. Like `cert_health` it is a pure
  **observation** about the host's own TLS hygiene, strictly orthogonal to edge
  attribution and the exposure verdict; it reads only cert fields already parsed
  from the one handshake and sends nothing. The `--csv` column is appended at
  the end, so every existing column index is unchanged.

## [0.26.0] — 2026-12-31

### Added
- **Passive certificate-health observation (`cert_health`).** w4f already
  parsed every certificate's remaining validity from its single handshake but
  only buried it in one line; it now surfaces an **expired** or **expiring-soon**
  cert as a first-class finding. A cert past its `not_after` reports
  `cert_health: "expired"`; one within 14 days of expiry that has not already
  renewed reports `"expiring"`; anything else `"ok"`. The soon-window is the
  tighter of 14 days or 20% of the certificate's own lifetime, so a healthy
  short-lived cert (Let's Encrypt's 6-day profile, the CA/Browser-Forum move
  toward ~47-day maximum validity) — observed mid-life with few days left by
  design — is not mistaken for a failing renewal, while normal/long certs keep
  the 14-day floor. Surfaced in
  the console block (`!cert EXPIRED …` / `EXPIRES in Nd`), the summary-table
  NOTES column (`CERT-EXPIRED` / `CERT-EXPIRING`), `--md`, a new trailing
  `--csv` column, and `--sarif` (`w4f/cert-expired` warning, `w4f/cert-expiring`
  note). This is a pure **observation** about the host's own TLS hygiene,
  strictly orthogonal to edge attribution and to the exposure verdict — an
  expired cert never names an edge, exposes an origin, or changes a verdict. It
  reads only data from the one handshake and sends nothing extra. The `--csv`
  column is appended at the end, so every existing column index is unchanged.

## [0.25.0] — 2026-12-31

### Changed
- **Per-IP reverse DNS: an origin-bypass lead is attributed to the exact address
  it belongs to, not the whole name.** `scanner.resolve()` now also returns
  `ptr_by_ip` (a per-address PTR map, alongside the unchanged flat `ptr` list),
  so the exposure engine judges each out-of-range address on ITS OWN reverse DNS.
  A mixed A-record holding the edge IP, a CDN BYOIP address AND a raw origin no
  longer over-lists the BYOIP address as a bypass candidate — only the address
  whose own PTR is a raw hosting origin is reported. Applies to both the A-record
  (`via: "rrset"`) lead and the `--origins` SAN-sibling leads. Falls back to the
  prior name-level behaviour when per-IP data is absent (no-dnspython mode, or an
  older `--json`/baseline replayed through `--baseline`), so nothing regresses.
  The direction of the narrowing is safe: it can only ever drop an address that
  carries no origin-PTR evidence of its own, never manufacture an accusation.

## [0.24.0] — 2026-12-31

### Changed
- **Mixed-A-record origin bypass is no longer masked as `PROTECTED`.**
  `exposure` confirmed `PROTECTED` whenever ANY resolved IP sat inside the edge's
  published range — so a host whose A-record held a real CDN edge IP **and** a
  leftover raw-origin IP (the classic "origin left in DNS next to the CDN") was
  reported fully protected, silently hiding an IP an attacker can hit directly to
  bypass the edge. Now, when the edge is range-confirmed but another resolved IP
  is outside EVERY edge range AND the name's reverse DNS is a raw hosting origin,
  that origin is surfaced as an `origin_candidates` finding (marked
  `via: "rrset"`), raising the same loud critical `ORIGIN?` callout / SARIF
  `w4f/origin-candidate` finding / `--baseline` regression as a SAN-sibling lead.
  The host stays `PROTECTED` (the edge genuinely IS inline for its own IP), so the
  headline is honest while the leak is no longer buried.
- Reuses the `ORIGIN_EXPOSED` two-part standard (outside every edge range AND an
  origin PTR), so a CDN's own BYOIP address — outside the published list but never
  carrying a hosting PTR (trap #10) — is NOT accused, and a multi-CDN host (an IP
  in another vendor's range) is not mistaken for an origin. No new exposure state
  or output field; `--md`/`--csv`/`--sarif`/`--metrics`/`--html` reporting is made
  provenance-aware ("in this A-record" vs "via SAN").

## [0.23.0] — 2026-12-31

### Changed
- **Exposure now reconciles block-page evidence (passive and `--verify`).**
  `exposure.assess()` previously derived its verdict only from attribution,
  resolved IPs and PTRs and never read the detected block page — so a host that
  served the edge's OWN refusal page could still be reported `EXPOSURE DIRECT` /
  `EDGE_UNVERIFIED` / falsely `ORIGIN_EXPOSED` on the same row as a `BLOCK`
  finding: a self-contradiction on the two headline features (exposure +
  `--verify`). A non-interception block page whose vendor corresponds to the
  attributed edge — exact match, a hyphen sublabel (`f5` / `f5-asm`), or a
  `product_of` relationship (`aws-cloudfront` / `aws-waf`, the WAF being that
  edge's enforcement point) — is now decisive proof the edge is inline: it
  yields `PROTECTED` with a `confirmed_by` provenance field (`passive` vs
  `verify`) and prevents a false `ORIGIN_EXPOSED` (the traffic demonstrably
  passed THROUGH the edge to that IP). A silent WAF (FortiWeb / AWS WAF — the
  canonical reason `--verify` exists) that is passively invisible but answers
  with its own block page now reports `PROTECTED`, not `DIRECT`.
- Guards (never a false accusation): a block page from a DIFFERENT vendor is a
  conflict and never masks a real exposure; `runs_on` shared-infrastructure
  links do NOT let the underlying network's block page confirm a platform edge
  (the parent/shared-infra overreach the specificity rule rejects); interception
  pages (trap #7) never confirm. A block-confirmed `PROTECTED` is surfaced
  per-host on the console with its provenance; a range-confirmed `PROTECTED`
  stays summarised in the rollup.

## [0.22.0] — 2026-12-31

### Changed
- **Comodo cWatch (`comodo-cwatch`) now detects the short `CWAF` banner.** The
  existing signature matched only the long `Server: Protected by COMODO WAF`
  form; a diverse cross-sector/region sweep found deployments that emit the short
  `Server: CWAF` (plus `x-generator: CWAF`) instead, which read as UNKNOWN. The
  rule now also matches those forms (and the "COMODO WAF" branch is tightened
  with a word boundary). No new vendor — this enhances an existing signature;
  resolves 1 previously-UNKNOWN host, 0 collisions across the whole corpus.
  `deployment` is now left unset (cWatch is sold both as a cloud service and a
  self-hosted ruleset — the Imperva both-ways precedent).

## [0.21.0] — 2026-12-31

### Fixed
- **F5 BIG-IP was silently missed on its canonical cookie.** The engine matches
  cookies case-sensitively (response headers get `re.I`, cookies do not), but the
  `f5` rules were `^bigipserver` / `^F5_` — the wrong case for the real
  `BIGipServer<pool>` persistence cookie and the lowercase `f5_cspm` cookie, so
  neither ever matched (trap-#6 "ships but never fires", the class AGENTS.md warns
  makes "a whole fleet look unprotected"). Now `(?i)^bigipserver` / `(?i)^f5_`.
  A live sweep showed 8 hosts gain F5: 2 UNKNOWN→f5 and 6 where the F5 LTM now
  surfaces as the edge above an haproxy/nginx/iis origin. 0 regressions.

### Added
- **Baffin Bay Networks** (`baffinbay`) — cloud WAF / DDoS reverse proxy
  (Stockholm). Detected by its vendor-exclusive `Server: baffin-bay-inlet` header;
  weighted like `f5-distributed-cloud`'s `volt-adc` since the token is exclusive.
  Found in the same case-audit: resolves 3 hosts, including a multi-tier stack
  where the true front WAF was previously mislabelled as an inner load balancer.

## [0.20.0] — 2026-12-31

### Fixed
- **Airlock Gateway WAF was silently undetectable passively.** The `airlock`
  cookie rules were `^al_sess=` / `^al-sess=` — lowercase and anchored to an
  immediate `=`, so they matched none of the real cookies Airlock sets
  (`AL_SESS-S`, `AL_SESS_IXOP-S`, `AL_BALANCE-S`, `AL_LB-S`: uppercase, with a
  `-S`/`_IXOP-S` suffix before the `=`). An Airlock-fronted site therefore read
  as a bare Apache origin. The rules are now case-insensitive and
  prefix-anchored on the documented `AL_SESS` / `AL_BALANCE` / `AL_LB` families.
  A live sweep showed 35 hosts flip from `apache` (origin, no WAF) to `airlock`
  (on-prem WAF edge, Apache as a layer), 0 regressions. The `--verify` block-page
  rule ("server detected a syntax error in your request") is unchanged.

## [0.19.0] — 2026-12-31

### Fixed
- **Azure Application Gateway now detected by its affinity cookie.** The
  `azure-appgw` signature keyed only on the `microsoft-azure-application-gateway`
  Server header, which App Gateway rarely emits (it forwards the backend's
  Server string). It now also matches its product-specific session-affinity
  cookie `ApplicationGatewayAffinity`/`…CORS`. A live sweep found 20 hosts
  carrying the cookie and detected on none; adding it resolves 16 (8
  UNKNOWN→ATTRIBUTED, 8 where the real App Gateway WAF edge now surfaces above
  the iis/nginx/apache backend origin), 0 regressions — an App Gateway behind a
  real CDN (Front Door, Akamai) still attributes the CDN as the edge.

## [0.18.0] — 2026-12-31

### Fixed
- **Storage / PaaS backends are origins, not edges** — so they stop masking the
  real CDN/WAF edge. A live sweep found hosts reported UNKNOWN (or mislabelled)
  because a backend tagged `deployment: cloud` competed as a rival edge and tied
  the real edge below the ambiguity floor:
  - `aws-s3` (object storage) → `deployment: origin`. A CloudFront-fronted host
    whose A record is the origin and whose response carries `x-amz-cf-id` +
    `server: AmazonS3` now attributes **aws-cloudfront** (S3 as a layer), not
    UNKNOWN.
  - `azure-app-service` (PaaS app hosting) → `deployment: origin`, and its
    redundant `azurefd.net` CNAME is dropped (that is Azure Front Door's edge
    identity, already owned by `azure-frontdoor`). Cloudflare/F5-fronted App
    Service hosts now attribute the real edge; a direct App Service host is an
    honest `origin` instead of a false `edge`.
  Differential over 8,178 corpus hosts: 19 UNKNOWN→ATTRIBUTED (real edges
  unmasked: cloudflare, aws-cloudfront, fortiweb, f5) + 29 role corrections, 0
  regressions. Benchmark unchanged.

## [0.17.0] — 2026-12-31

### Changed
- **ECH public_name now feeds attribution** (v0.16.0 added the HTTPS-RR probe
  as an observation; this makes its one safe signal count). The ECH
  **public_name** from the HTTPS (type 65) record is matched as a cname-class
  signal by a new, dedicated `ech` signature field (boundary-anchored). Because
  a public_name is a string the host sets unilaterally in its own ECH config —
  unlike a CNAME, which the vendor must honour to serve traffic — it is confined
  to explicitly-vetted ECH-provider identities (`cloudflare-ech.com` →
  cloudflare) and is NOT matched against arbitrary vendors' cname rules, so a
  host cannot claim an unrelated edge by naming it. Lookalike-safe
  (`cloudflare-ech.com.evil.com` does not match); evidence is reported honestly
  as `ech-public-name: …`. Validated regression-free on an 8,132-host
  differential (0 state/vendor changes); benchmark unchanged.

  The HTTPS-RR `ipv4hint`/`ipv6hint` are deliberately kept as a pure
  observation and NOT fed into netblock matching: a hint is not the address the
  client connected to and is as spoofable as a header, so giving it netblock
  weight would manufacture cross-vendor candidates and disarm the
  ranges_contradict calibration (trap #10).

## [0.16.0] — 2026-12-31

### Added
- **HTTPS/SVCB DNS record probe + ECH observation (RFC 9460).** When dnspython
  is present, w4f now queries the HTTPS (type 65) record and reports it as a
  passive observation: ALPN (h3 support), Encrypted Client Hello posture and its
  distinctive public_name (e.g. `cloudflare-ech.com`), and the published
  `ipv4hint`/`ipv6hint` edge IPs. Shown on the console `https` line and in the
  `https` result field; degrades to nothing without dnspython or without a
  record. Observation only in this release — it feeds no attribution yet.

## [0.15.0] — unreleased

### Changed
- **Bot-management vendors are now modelled as add-ons, not rival edges.** A
  bot-manager (datadome, perimeterx, kasada, arkose, distil, queue-it,
  shape-security) rides alongside the edge — it no longer competes for "the
  edge". Previously a header-only CDN tied with a bot-manager header fell to the
  weak-close-call UNKNOWN (a sweep caught the azion + datadome shape); now the
  CDN is attributed and the bot is reported as an add-on (in the RELATED
  section). A bot-only host still attributes to the bot, and an add-on outranks
  a bare origin. New `addon: true` signature flag (validated); see AGENTS.md
  known trap #11. No regressions across the validation sweeps; benchmark
  unchanged.

## [0.14.1] — unreleased

### Fixed
- **CNAME signatures silently disabled in stdlib-only (no-dnspython) mode.** The
  `getaddrinfo` canonical-name fallback called `getaddrinfo` without
  `AI_CANONNAME`, so `info[3]` was always empty and degraded mode collected NO
  CNAME — every CNAME signature (github-pages and all the v0.12–0.14 delegation
  domains) was silently inoperative without dnspython installed. Now passes
  `AI_CANONNAME` (getaddrinfo returns the final canonical name, e.g.
  `www.prophaze.com` -> `ddospro.kubewaf.com`), `rstrip`s the result as
  cross-resolver insurance, and the matcher normalises trailing dots as defence
  in depth.

## [0.14.0] — unreleased

### Added
- **`prophaze`** (WAF) — Prophaze KubeWAF's `kubewaf.com` delegation CNAME
  (boundary-anchored), surfaced by a regional sweep.
- **`cloudrity`** (WAF) — Viettel Cloudrity's distinctive `Server: Cloudrity`
  token (header-only, LOW confidence; a unique product name with near-zero
  collision).

## [0.13.0] — unreleased

### Added
- **`deno-deploy`** (platform) — Deno Deploy's `Server: deployd`,
  `x-deno-trace-id`, `cache-status: deno`, and `*.deno-cluster.net` nodes.

### Fixed
- **`belugacdn`** was incomplete — it keyed on `Server: Beluga` + a cookie, but
  current builds answer `Server: NuCDN/<ver>` with `x-beluga-*` trace headers.
  A BelugaCDN host on the NuCDN build now attributes instead of reading as
  unknown edge. Server token stays boundary-anchored.
- **`cloudbric`** (WAF) was block-page/`--verify` only — added its passive
  `cbricdns.com` delegation CNAME (boundary-anchored), so a Cloudbric-fronted
  host is identifiable without a probe.
- **`azion`** now also matches its own `azioncdn.net` delegation CNAME, not just
  the `x-azion-*` headers — a CNAME-visible Azion host attributes even when a
  co-located bot-manager header would otherwise tie it to UNKNOWN.

### Known limitation
- A bot-manager (e.g. DataDome) behind a small header-only CDN (e.g. Azion) can
  tie the CDN and read as UNKNOWN; behind a major CDN it is harmless (netblock
  wins). Fails safe (never a misattribution). The add-on–role fix is designed
  and recorded in AGENTS.md (known traps #11) but deliberately not yet shipped.

## [0.12.0] — unreleased

### Added
- **Four coverage additions**, each surfaced as "unknown edge" by a passive
  sweep of diverse public hosts and promoted on a distinctive, vendor-owned
  signal:
  - **FortiWeb Cloud** (WAF-as-a-Service) — extends the `fortiweb` signature
    with the `fortiwebcloud.net` delegation CNAME (Fortinet onboarding issues
    `<app>.P<id>.fortiwebcloud.net`). A FortiWeb-Cloud-fronted host that passed
    silently now attributes to the WAF.
  - **`apisix`** (gateway) — Apache APISIX's default `Server: APISIX[/version]`
    token, mirroring the `kong` model (on-prem middleware).
  - **`edgenext`** (CDN) — the `edgenextcname.com` delegation CNAME.
  - **`azure-static-web-apps`** (platform) — the `*.azurestaticapps.net` product
    domain, distinct from azure-frontdoor / azure-app-service.

## [0.11.0] — 2026-12-30

### Added
- **`github` signature** — GitHub's own serving platform (github.com), which a
  passive sweep surfaced as "unknown edge". It carries `x-github-edge-region` /
  `x-github-request-id` / `Server: GitHub.com`; because GitHub Pages (Fastly)
  carries the same headers, `github` is modelled as an origin/platform — a layer
  UNDER the Fastly edge on a Pages host, and the recognised platform on
  github.com — gated on `x-github-edge-region` so it never fires on a bare
  `Server: GitHub.com` echo. Separate from `github-pages`.

## [0.10.3] — 2026-12-30

### Fixed
- **Range-mismatch calibration no longer flags real BYOIP / partner-network
  edges.** A passive sweep of popular sites showed the v0.10.0 calibration
  wrongly reported `CDN-UNVERIFIED` for genuine edges on uncommon IPs:
  Cloudflare BYOIP (a site announcing its own IP range through Cloudflare) and
  Fastly serving GitHub Pages on GitHub's own range. Both still answer with the
  vendor's distinctive operational headers (`cf-ray`, `x-served-by`). The
  calibration now fires ONLY when a match rests on the generic `server` header
  alone — no distinctive operational header and no cookie — which is the shape
  of a lazily-set `Server` string and never that of a real edge. Lazy-spoof
  protection is retained for Cloudflare, Fastly and CloudFront; real edges on
  uncommon IPs are no longer downgraded.

## [0.10.2] — 2026-12-30

### Changed
- Surface the range-mismatch calibration in every output, not just the console:
  a `CDN-UNVERIFIED` host now appears in the `--html` report (a summary card, a
  findings-section tag, and the explanatory detail) and as a new
  `w4f_header_mismatch` gauge in `--metrics`. Closes the gap where a potential
  spoof/misconfiguration was only visible in the terminal view.

## [0.10.1] — 2026-12-30

### Changed
- Extended the range-mismatch calibration to **AWS CloudFront** (`ranges_complete`):
  CloudFront serves only from AWS-owned CLOUDFRONT IPs (no customer BYOIP), so
  its authoritative published list is its complete edge space. A CloudFront
  header on a public IP in none of those ranges is now `UNKNOWN`
  (`CDN-UNVERIFIED`) rather than attributed. Even safer than the Cloudflare case
  — CloudFront has no BYOIP exception.

## [0.10.0] — unreleased

### Changed
- **Range-mismatch calibration.** A vendor whose signature sets the new
  `ranges_complete` key publishes its FULL, authoritative edge address space
  (Cloudflare, Fastly). When a match rests only on a spoofable `Server` header
  or cookie AND the host's public IP is in NONE of that vendor's published
  ranges, w4f no longer gives a (low-confidence) attribution: it reports
  `UNKNOWN` with a `header_mismatch` field and a neutral `CDN-UNVERIFIED` flag,
  because a spoofable header the vendor's own network does not support cannot
  confirm its edge. The usual real edge is caught by netblock and is
  unaffected; hard CNAME/cert evidence overrides the calibration; and an edge
  header seen on a hard-identified origin (EC2 PTR, etc.) stays attributed so
  the exposure engine still flags the origin leak. The report states the fact
  without accusing — the out-of-range IP may be a set header, a
  misconfiguration, or an uncommon real edge IP (BYOIP or a regional partner
  network), so w4f says "cannot confirm", not "spoofed".

## [0.9.1] — 2026-12-30

### Fixed
- Added Fly.io's published IPv6 edge block (`2a09:8280::/29`, registered to
  Fly.io), so a Fly host reached over IPv6 is recognised on its netblock and
  reported `PROTECTED` instead of `EDGE_UNVERIFIED`. (Vercel/Render/CDN77 serve
  no IPv6 or publish no IPv6 list, so they are unchanged; Akamai publishes no
  simple IP list and stays header/CNAME-based.)

## [0.9.0] — 2026-12-30

### Added
- **HTML report** (`--html FILE`): a self-contained report — summary cards, a
  findings section (origin-exposed, inconsistent, cert-mismatch, origin leads,
  errors, worst first) and the full host table. Inline CSS, no scripts, no
  external loads; all remote-derived text is HTML-escaped. A shareable
  deliverable for a report or a channel.

## [0.8.0] — 2026-12-30

### Added
- **Certificate-coverage check** (`cert_mismatch`): flags when the presented TLS
  certificate does not cover the scanned hostname (RFC 6125 wildcard matching
  against the cert's SANs, or the subject CN when it has none) — a
  default/fallback backend, a misconfigured edge, or a leaked origin cert.
  Surfaced in the table, the per-host block, `--json`, and a `w4f/cert-mismatch`
  SARIF finding. Passive (uses the cert already fetched); only set when
  decidable; verified zero false positives across a diverse real-world sweep.

## [0.7.1] — 2026-12-30

### Fixed
- A Vercel site placed behind a customer's own Cloudflare (Cloudflare `cf-ray`
  plus Vercel origin headers) was reported `UNKNOWN` from a weak tie. Vercel now
  declares Cloudflare as a possible carrier (`runs_on`), so Cloudflare is named
  as the edge with Vercel in `related` as the platform behind it — consistent with how Render and
  WP Engine behind Cloudflare already resolve. Found by a diverse validation
  sweep (passive, results kept out of the repo).

## [0.7.0] — 2026-12-30

### Added
- **Metrics export** (`--metrics FILE`): Prometheus text — hosts by
  exposure state, hosts by edge vendor, errors, mTLS, inconsistent and
  origin-candidate counts, and `w4f_regressions_total` when `--baseline` is
  given. For a node_exporter textfile collector, to dashboard and alert on
  exposure over time. Completes the monitoring loop with `--baseline`.

## [0.6.0] — 2026-12-30

### Added
- **Baseline diff / monitoring** (`--baseline FILE`): compare a scan against a
  previous `--json` and report what changed — an edge that disappeared, a host
  that became `ORIGIN_EXPOSED` or inconsistent, a new leaked-origin candidate, a
  cert/SPKI rotation. Exposure regressions are called out, and the run exits 3
  when any host regressed, so a scheduled scan can alert without parsing output.
  Pure functions in `w4f/diff.py`; no new I/O beyond reading the baseline file.

## [0.5.0] — 2026-12-30

### Added
- 13 WAF/CDN/bot signatures from vendor documentation, closing part of the
  detection-breadth gap. Passive: Comodo cWatch, NSFOCUS, BelugaCDN, Queue-it,
  Imunify360, Chaitin SafeLine, dotDefender, Ergon Airlock. Block-page
  (`--verify`): Nemesida, ThreatX, Cloudbric, BitNinja, and Imperva/Distil bot
  protection. Each with a positive and a negative test; generic signals the
  vendors share (e.g. ThreatX's `X-Request-Id`) are deliberately not used.

## [0.4.0] — 2026-12-30

### Added
- **Passive origin discovery** (`--origins`, opt-in): resolves the certificate's
  SAN siblings that share the target's own registrable domain (DNS only — the
  siblings are never fetched) and flags any that resolve to a raw origin outside
  every known edge range. A WAF-bypass lead the active origin-finders get from
  Censys/Shodan, found here from the certificate alone. Reported in
  `exposure.origin_candidates`, the table, the rollup, a `origin_candidates` CSV
  column, and a `w4f/origin-candidate` SARIF finding. Only same-domain SAN names
  are ever resolved, so a shared CDN certificate's other customers are never
  touched. A lead to confirm, never a claimed origin.

## [0.3.0] — unreleased

Adoption and distribution. No change to scan behaviour; this release makes w4f
easier to find, trust, adopt and run.

### Added
- **Single-file build** (`scripts/build_pyz.py`): a dependency-free `w4f.pyz`
  that runs on any Python 3.10+ with no install (stdlib-only mode). Attached to
  each GitHub release.
- **Recipes** (`docs/recipes.md`): pipeline usage (`subfinder | httpx | w4f`),
  exposure/bypass triage with jq, and SARIF for a code-scanning dashboard.
- **Comparison** in the README with wafw00f, whatwaf, httpx, nuclei, cdncheck,
  Wappalyzer and the origin-finders — honest about where w4f differs and where
  those tools do more.
- **Community health files**: CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, and issue
  / pull-request templates.
- Broader accuracy-benchmark corpus (more vendors and adversarial exposure
  cases) and Changelog / Documentation links on the PyPI page.

## [0.2.0] — 2026-12-30

A minor-version bump for a new capability: w4f now reports **exposure**, not
just attribution.

### Added
- **Exposure analysis** (`w4f/exposure.py`): for every host, whether the
  detected edge is actually in the path — `PROTECTED`, `ORIGIN_EXPOSED`,
  `EDGE_UNVERIFIED` or `DIRECT` — derived only from passive data (resolved IP
  vs the vendor's published ranges, reverse DNS, certificate SANs). Across a
  scanned set it flags hosts whose sibling is better protected (`inconsistent`),
  and it surfaces sibling hostnames from the certificate's SAN list. Shown in
  `--json`/`--csv`/`--sarif`, the table, the per-host block and the rollup; an
  `ORIGIN_EXPOSED` host raises a dedicated `w4f/origin-exposed` SARIF finding
  and sorts first. Calibrated to stay low-false-positive.
- **Pipeline input**: stdin now accepts URLs and `httpx`/`subfinder` JSON lines,
  not just bare hosts, so `subfinder -d x | httpx | w4f` works directly.
- **Accuracy benchmark** (`scripts/benchmark.py`): runs the real pipeline over
  a labelled synthetic corpus and reports state/vendor accuracy, macro
  precision/recall, exposure accuracy, calibration and the false-positive rate.
  A regression + calibration gate in CI, not a field-accuracy claim.

## [0.1.47] — 2026-12-30

### Added
- Six signatures seen across the financial sector: **F5 Distributed Cloud**
  (`volt-adc` / `x-volterra-location` / `*.ves.io`, previously mislabelled as
  on-prem `f5`), **Radware Cloud** (`*.radwarecloud.net`, delivered via
  CloudFront), **Hostinger** (`hcdn` / `x-hcdn-*` / `*.cdn.hstgr.net`),
  **HiNet CDN** (Chunghwa Telecom; `*.cdn.hinet.net`), **Indusface AppTrana**
  (`*.induscdn.com`) and **SiteGuard** (`*.waf.siteguardcloud.net`).

### Fixed
- `Server: rdwr` (shared by Radware's on-prem Alteon/AppWall) now maps to the
  on-prem `radware` signature; Radware Cloud requires the `radwarecloud.net`
  CNAME, so an on-prem appliance is no longer reported as the cloud WAF.
- `imperva` also matches `x-cdn: Imperva` (newer deployments) alongside `incap`.
- `wedos` also matches its `x-protected-by: WEDOS` header.

## [0.1.46] — 2026-12-30

### Added
- 19 signatures. CDNs: CDN77, CacheFly, Merlin CDN. Platforms: Netlify, GitHub
  Pages, Fly.io, Render, Railway, Shopify, Webflow, Framer, Pantheon, WP Engine,
  WordPress.com. Hosting, reported as origins: Heroku, Kinsta, Acquia,
  Platform.sh, Google Cloud.
- IP ranges for 24 products, up from 7. Cloudflare, Fastly, CloudFront, Global
  Accelerator, Imperva, ArvanCloud and Front Door now follow the vendors'
  published lists, including IPv6.
- More signals for Vercel, Front Door, Gcore, KeyCDN, Kakao, Alibaba Cloud, Wix,
  WordPress VIP and Squarespace.
- Signatures accept `runs_on`, for platforms carried by another vendor's network.
- Signature references are checked at startup. A `W4F_SIGNATURES` file is rejected
  if `product_of` or `runs_on` names an unknown vendor, or one that has a
  `product_of` or `runs_on` itself.
- `--sort edge` lists hosts without a recognised edge last, including those where
  only a web server was found.
- `scripts/check_ranges.py` reports drift from the published lists.

### Fixed
- `*.googleusercontent.com` addresses were reported as `google-gfe`. Any Google
  Cloud address has that name, so they are now `google-cloud`, an origin.
- Ranges that were wider than the published ones are narrowed (Fastly, Global
  Accelerator, CloudFront).
- Hosts whose state is `UNKNOWN` because of tied weak matches were still named
  after one of them in the table and SARIF. They now show as unknown, with the
  candidates listed, also in Markdown and `--sort edge`. CSV keeps the top match in `verdict`; check `state`.
- Hosts that fail DNS now carry an `attribution` with state `ERROR`.

## [0.1.45] — 2026-12-30

### Fixed
- EC2 hosts outside us-east-1 were reported as `aws-elb`. Their PTR names now
  match `aws-ec2`; load balancers are still found by CNAME and `server` header.
- Cloudflare challenge pages could come back `UNKNOWN` because `cloudflare` and
  `cloudflare-waf` competed. Add-on products now report under their parent, in
  a new `attribution.related` list. Also applies to AWS WAF, Fastly WAF and
  Cloudflare Workers.
- A recognised origin no longer outranks a recognised edge.
- `pepyaka` no longer matches on `x-cache-status`, nor `tengine` on
  `x-server-id`. Both headers are generic.
- When every address of a host fails, the most useful error is reported. An
  IPv4 timeout is no longer hidden by an IPv6 "network is unreachable".

### Changed
- If only a web server or host was recognised, the table shows
  `unknown (nginx)` rather than `nginx`, and SARIF files it under
  `w4f/unknown-edge` as a note. JSON still names it, with `"role": "origin"`.
- CSV gains a final `role` column.
- Signatures accept an optional `product_of` list.
- README rewritten; the JSON, error and exit code reference is now in
  `docs/output.md`.

## [0.1.44] — 2026-12-30

Full-codebase review (features, quality, security). First release from the
fresh repository; earlier per-release notes are not carried over.

### Security
- Control characters stripped from every server-controlled string (headers,
  cookies, title, cert names) — blocks terminal escape / line-forging.
- `--csv` neutralises formula prefixes; `--md` escapes `|`, `<`, `>`, newlines.
- Redirects to private/loopback/link-local IP literals are refused unless the
  original target was internal; `http://` redirects no longer followed on TLS.
- CLI rejects `--workers < 1`, `--timeout <= 0`, and `--path`/`--ws` values
  containing whitespace/control characters (request-header injection).

### Fixed
- `requires` netblock specs never matched (`ip in list_of_networks`).
- Adaptive throttle now actually applies (pacing moved into the worker).
- IPv6 targets (`[v6]:port`, bare v6) parse; Host header carries non-443 port.
- False positives: `aws-waf` on any S3 response, `aws-s3` CNAME spanning
  separate CNAMEs, `cloudflare` on vanity CNAMEs, `pepyaka` on every Fastly
  CNAME (made Fastly hosts UNKNOWN), loose `shape`/`huawei` header rules.
- `--md` keeps DNS evidence on errored hosts and flags interception.
- Result gains `evidence_split` when the GET followed a redirect to another host.
- Packaging: `setuptools>=77` (SPDX license), `find_packages` in `setup.py`.
