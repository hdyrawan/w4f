"""chaitin-safeline — waf vendor signature. See _template.py for the schema.

Chaitin SafeLine (雷池) WAF. Sets an `sl-session` cookie on responses, and its
block page says "blocked by Chaitin SafeLine Web Application Firewall" with
`slg-*` CSS classes and an `event id:` comment. The cookie alone is weak (it is
short); the block-page body is the strong signal. When a gateway such as APISIX
fronts SafeLine the Server token is the gateway's, so Server is not used.
Verified from Chaitin's APISIX integration docs (2026-12-30).
"""

VENDOR = {'name': 'chaitin-safeline', 'deployment': 'on-prem',
 'block': {'body_any': ['blocked by chaitin safeline', 'slg-caption',
                        'slg-text'], 'priority': 48},
 'cookies': [r'^sl-session=']}
