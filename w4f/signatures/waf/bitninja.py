"""bitninja — waf vendor signature. See _template.py for the schema.

BitNinja server-side security. Its anti-bot page says "Security check by
BitNinja" / "Visitor anti-robot validation". Verified 2026-12-30.
Block-page / --verify path.
"""

VENDOR = {'name': 'bitninja', 'deployment': 'on-prem',
 'block': {'body_any': ['security check by bitninja',
                        'visitor anti-robot validation'], 'priority': 50}}
