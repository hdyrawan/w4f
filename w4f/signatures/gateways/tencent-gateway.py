"""tencent-gateway — gateways vendor signature. See _template.py for the schema.

Identified by its own Server token only. Its former CNAME rule
(`tencentcs.com|dnspod|tcdn`) is shared with tencent-cdn / tencent-edgeone, so
it made every Tencent-CDN host a three-way tie (UNKNOWN). Shared signals are
rejected by the specificity check (AGENTS.md step 4).
"""

VENDOR = {'name': 'tencent-gateway', 'deployment': 'cloud',
 'headers': {'server': r'^stgw(?:/|$)|trpc-gateway', 'x-upstream-latency': None}}
