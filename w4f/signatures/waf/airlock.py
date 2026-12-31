"""airlock — waf vendor signature. See _template.py for the schema.

Ergon Airlock Gateway/WAF (reverse-proxy web application firewall, common in
EU/CH finance). It forwards the origin's Server header (typically Apache/nginx),
so — like FortiWeb — it is invisible in the Server string and identified
PASSIVELY by the `AL_` cookies it sets, or on its block page.

Cookies: Airlock sets session and load-balancing cookies under the default `AL_`
prefix. `AL_SESS` (gateway session) and `AL_BALANCE` (load balancing) are named
in Airlock's own docs (docs.airlock.com); the real responses carry them with a
`-S` secure / `_IXOP-S` variant suffix (`AL_SESS-S`, `AL_SESS_IXOP-S`,
`AL_BALANCE-S`). `AL_LB` is not in those docs but is observed as `AL_LB-S` and
fits the same `AL_`+`-S` convention (an alternate load-balancer cookie), so it
is included as a weak corroborator. Match is case-insensitive and anchored to the
name prefix plus a terminator (`[-_=]`), so the `-S`/`_IXOP-S`/`=` shapes are
caught while lookalikes (`al_lbaseline`, `AL_SESSMENT`) are not — the earlier
`^al_sess=` rule required
a lowercase name and an immediate `=`, so it silently missed every real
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
          'cookies': [r'(?i)^al_sess[-_=]', r'(?i)^al_balance[-_=]',
                      r'(?i)^al_lb[-_=]']}
