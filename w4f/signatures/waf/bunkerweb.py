"""bunkerweb — waf vendor signature. See _template.py for the schema.

BunkerWeb (github.com/bunkerity/bunkerweb) — an nginx-based self-hosted
reverse-proxy WAF (ModSecurity + OWASP CRS + bad-behavior all default-on). It
sits in front of an origin, so it is modelled on-prem (cf. anubis / janusec).
Written from scratch from the vendor's own v1.6.20 source; no detection code
borrowed.

Deliberately NO passive header/cookie rule: BunkerWeb STRIPS its own
identifiers — REMOVE_HEADERS defaults to "Server Expect-CT X-Powered-By ..."
(src/common/core/headers/plugin.json) and `server_tokens off`, and the session
cookie's name defaults to `random` (src/common/core/sessions/plugin.json). So a
healthy BunkerWeb response is intentionally anonymous (a correct false negative
-> "unknown edge", never a false positive).

The identity is on its BLOCK / CHALLENGE page (`--verify`, and passively on any
refusal status via the status gate). INTERCEPTED_ERROR_CODES defaults to
"400 401 403 404 405 413 429 500 501 502 503 504"
(src/common/core/errors/plugin.json), so a default install serves its own
error.html on a 403; with CRS on by default, the --verify probe provokes exactly
that. The page carries brand-unique tracking strings — `utm_source=bwerror`
(src/common/core/errors/files/error.html) and, on the opt-in antibot
interstitial, `utm_source=bwantibot` (src/common/core/antibot/files/*.html). Keyed
on the utm string, not the bare word "bunkerweb", so a blog post merely naming
the product does NOT match. No `needs_block_status` (page-specific, absent from
healthy responses).
"""

VENDOR = {'name': 'bunkerweb', 'deployment': 'on-prem',
          'block': {'body_any': ['utm_source=bwerror', 'utm_source=bwantibot'],
                    'priority': 45}}
