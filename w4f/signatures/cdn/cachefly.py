"""cachefly — cdn vendor signature. See _template.py for the schema.

CacheFly. Edges answer `Server: CFS <n>` with `x-cf1` / `x-cf-reqid`; customers
CNAME to `*.cachefly.net`. Verified on a customer site (2026-12-30).
The `x-cf-*` names look like Cloudflare's but are not. CacheFly's published
rproxy list covers origin pulls, not the edge, so it is not used as `nets`.
"""

VENDOR = {'name': 'cachefly', 'deployment': 'cloud',
 'headers': {'server': r'^cfs \d+$', 'x-cf-reqid': None},
 'cname': r'\.cachefly\.net(?:\s|$)'}
