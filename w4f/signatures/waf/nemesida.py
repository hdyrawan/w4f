"""nemesida — waf vendor signature. See _template.py for the schema.

Nemesida WAF (PentestIt). Block page says "Suspicious activity detected … Access
to the site is blocked" and references nemesida-security.com; it answers with
the unusual status 222. Verified 2026-12-30. Block-page / --verify path.
"""

VENDOR = {'name': 'nemesida', 'deployment': 'on-prem',
 'block': {'body_any': ['access to the site is blocked',
                        'nemesida', 'nemesida-security.com'], 'priority': 47}}
