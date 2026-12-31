"""sakura — cdn vendor signature. See _template.py for the schema.

Sakura Internet (Japan hosting/CDN). Customer edges GSLB through
`site-*.gslb*.sakura.ne.jp` CNAMEs (verified on Sakura's own properties,
2026-08-15). Keys on the `gslb*` label specifically, NOT on any `*.sakura.ne.jp`:
the bare suffix is Sakura's general rental-hosting zone (mostly plain origins),
so matching it attributed a rental ORIGIN to the Sakura CDN EDGE (AGENTS.md trap
#12). The origin behind the GSLB is still not a signal.
"""

VENDOR = {'name': 'sakura',
 'cname': r'(?:^|[\s.])gslb[a-z0-9-]*\.sakura\.ne\.jp(?:\s|$)'}
