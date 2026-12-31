"""airlock — waf vendor signature. See _template.py for the schema.

Ergon Airlock Gateway/WAF (reverse-proxy web application firewall, common in
EU/CH finance). It forwards the origin's Server header (typically Apache/nginx),
so — like FortiWeb — it is invisible in the Server string and identified
PASSIVELY by the `AL_` cookies it sets, or on its block page.

Cookies: Airlock sets session and load-balancing cookies under the default `AL_`
prefix — observed in the wild as `AL_SESS-S`, `AL_SESS_IXOP-S`, `AL_BALANCE-S`,
`AL_LB-S` (a `-S`/`_IXOP-S` suffix on the documented `AL_SESS` / `AL_BALANCE`
names; docs.airlock.com). Match is case-insensitive and prefix-anchored so the
secure/variant suffixes are caught — the earlier `^al_sess=` rule required a
lowercase name and an immediate `=`, so it silently missed every real
(uppercase, suffixed) cookie and the WAF read as a bare Apache origin. The `AL_`
prefix is a configurable Expert Setting Airlock recommends against changing, so
the default is the overwhelming common case. Block page says "server detected a
syntax error in your request". Verified 2026-12-31 (names only, per code-only).

deployment on-prem: a self-hosted datacenter appliance/VM in front of the
customer's origin, so role_of() treats it as the edge and the forwarded
Apache/nginx becomes an origin layer.
"""

VENDOR = {'name': 'airlock', 'deployment': 'on-prem',
          'block': {'body_any': ['server detected a syntax error in your request'],
                    'priority': 46},
          'cookies': [r'(?i)^al_sess', r'(?i)^al_balance', r'(?i)^al_lb']}
