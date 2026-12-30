"""apisix — gateways vendor signature. See _template.py for the schema.

Apache APISIX API gateway. Its responses carry `Server: APISIX` by default
(with the version when enable_server_tokens is on, e.g. `APISIX/3.14.1`);
`enable_server_tokens: false` only drops the version, and removing the product
name needs a source edit, so the token is a reliable passive signal — the same
model as the kong gateway. Self-hosted middleware, not a hosted edge.
"""

VENDOR = {'name': 'apisix', 'deployment': 'on-prem',
 'headers': {'server': r'^apisix'}}
