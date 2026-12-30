"""deno-deploy — platforms vendor signature. See _template.py for the schema.

Deno Deploy (the Deno edge runtime). Its responses answer `Server: deployd`,
stamp `x-deno-trace-id`, and carry a `cache-status: deno; ...` token; isolates
run on `*.deno-cluster.net` nodes and apps are served from `*.deno.dev`. The
`x-deno-trace-id` header and `deployd` server token are Deno-specific.
Observed 2026-12-30.
"""

VENDOR = {'name': 'deno-deploy', 'deployment': 'cloud',
 'headers': {'x-deno-trace-id': None, 'server': r'^deployd$',
             'cache-status': r'(?:^|[\s,])deno(?:;|\s|$)'},
 'cname': r'(?:^|[\s.])deno-cluster\.net(?:\s|$)'}
