"""threatx — waf vendor signature. See _template.py for the schema.

ThreatX WAF (A10). Block page body is exactly "Forbidden - ID: <32 hex>" with a
403. NOTE: ThreatX also sets X-Request-Id, but that header is generic (Rails,
Envoy, Heroku, …) and is deliberately NOT used. Verified 2026-12-30.
"""

VENDOR = {'name': 'threatx', 'deployment': 'cloud',
 'block': {'body_any': ['forbidden - id:'], 'priority': 49}}
