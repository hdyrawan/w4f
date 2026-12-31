"""zenedge — cdn vendor signature. See _template.py for the schema.

Zenedge is the edge/WAF Oracle acquired in 2018; it is the engine behind
**Oracle Cloud Infrastructure WAF** (OCI WAF / WAAS). The detection name stays
``zenedge`` (it is the SARIF rule id w4f/zenedge and is baked into consumers'
baselines), but a match here means an OCI-WAF-fronted host.

Oracle's HTTP-headers reference documents which headers OCI WAF adds and in
which DIRECTION. w4f only parses the RESPONSE to its one GET, so only the
response-side headers are usable:
  - ``X-Zen-Fury``            — added to the response to the client (an
                                encrypted node token). Usable.
  - ``X-Cdn: Served-By-Zenedge`` — added to the response to the client.
                                Usable. ``X-Cdn`` is a generic header name
                                shared across CDNs (imperva, maxcdn also use
                                it), so it is matched by its distinctive VALUE.
  - ``Zen-Host: ZENEDGE``     — added to the REQUEST forwarded to the origin,
                                NOT the client response. Deliberately NOT a
                                signature here: it never appears in anything a
                                passive scanner observes (a "ships but never
                                fires" dead rule, per known-traps #6/#13).
Provenance: Oracle OCI WAF HTTP-headers reference, verified 2026-12.
"""

VENDOR = {
    'name': 'zenedge',
    'deployment': 'cloud',
    'headers': {
        'server': 'zenedge',
        'x-zen-fury': None,
        'x-cdn': r'served-by-zenedge',
    },
}
