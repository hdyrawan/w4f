r"""anubis — waf vendor signature. See _template.py for the schema.

Anubis (TecharoHQ) — a self-hosted reverse-proxy "web AI firewall" that gates an
origin behind a SHA-256 proof-of-work interstitial to turn away AI scrapers. It
sits between a front proxy (nginx/Caddy) and the app, like a self-hosted WAF, so
it is modelled on-prem (cf. chaitin-safeline), not as a cloud add-on.

Two vendor-unique passive markers, so collision risk is near zero:
  - COOKIE: a signed-JWT cookie whose name begins `techaro.lol-anubis` (the auth
    cookie `techaro.lol-anubis`, plus the `-cookie-verification` and
    `-original-referer` variants). The vendor's own domain is in the name.
  - CHALLENGE/DENY PAGE: Anubis serves its own assets and deny page under the
    fixed path `/.within.website/x/cmd/anubis/` (reject.webp, bench.mjs, the api
    prefix) and the deny page says "running Anubis version <v>". Matched
    lowercased, as the parser lowercases the body.

Deliberately NOT used: the `X-Anubis-Status` / `-Rule` / `-Action` headers are
set on the UPSTREAM request before proxying, not on the client response, so a
passive scan never sees them — using them would be a dead rule. The deny/
challenge interstitial is served with HTTP 200, so the block-page markers fire
under --verify (unconditional match) and passively only when a deployment
returns a refusal status; the cookie is the status-independent passive signal.

Written from scratch from the Anubis source (anubis.go cookie/path constants,
web/index.templ asset paths) and a live v1.29.1 deny page, verified 2026-12-31.
No netblock/PTR claim. Live-validated 2026-12-31: a passive scan of the vendor's
own demo attributes `anubis` via the `techaro.lol-anubis` cookie (set on the
response), so the cookie fires passively as intended; offline regex tests below
cover both the cookie and the block markers.
"""

VENDOR = {'name': 'anubis', 'deployment': 'on-prem',
 'block': {'body_any': ['/.within.website/x/cmd/anubis/',
                        'running anubis version'], 'priority': 47},
 'cookies': [r'^techaro\.lol-anubis']}
