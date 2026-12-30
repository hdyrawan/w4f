"""nemesida — waf vendor signature. See _template.py for the schema.

Nemesida WAF (PentestIt). Its block page carries the distinctive
`nemesidawaf-bt` identifier and the "Suspicious activity" / "403 ACCESS IS
BLOCKED" wording (confirmed against Nemesida's own default 403 page). The brand
identifier is the reliable marker; a bare "access is blocked" phrase is generic
and is deliberately NOT used alone. Block-page / --verify path.
"""

VENDOR = {'name': 'nemesida', 'deployment': 'on-prem',
 'block': {'body_any': ['nemesidawaf', 'nemesida waf'], 'priority': 47}}
