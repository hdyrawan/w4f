"""zenedge — cdn vendor signature. See _template.py for the schema.

Zenedge is the edge/WAF Oracle acquired in 2018; it is the engine behind
**Oracle Cloud Infrastructure WAF** (OCI WAF / WAAS). The detection name stays
``zenedge`` (it is the SARIF rule id w4f/zenedge and is baked into consumers'
baselines), but a match here means an OCI-WAF-fronted host. Oracle's own docs
list the headers it injects (``X-Zen-Fury`` — an encrypted node token;
``X-Cdn: Served-By-Zenedge``; ``Zen-Host``), and ship a support note on
*removing* them — so matching more than one gives defense in depth when an
operator strips a subset. ``X-Cdn`` is a generic header name shared across
CDNs, so it is matched by its distinctive VALUE, not mere presence.
Provenance: Oracle OCI WAF HTTP-headers reference, verified 2026-12.
"""

VENDOR = {
    'name': 'zenedge',
    'deployment': 'cloud',
    'headers': {
        'server': 'zenedge',
        'x-zen-fury': None,
        'zen-host': None,
        'x-cdn': r'served-by-zenedge',
    },
}
