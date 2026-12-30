"""queue-it — bot vendor signature. See _template.py for the schema.

Queue-it virtual waiting room. After admission the connector domain carries a
`QueueITAccepted-SDFrts345E-V3_<eventId>` cookie, and during a queue the host
is steered to `*.queue-it.net`. Both markers are unique. It is a traffic /
bot-management edge, not a WAF. Verified from Queue-it's cookie statement
(2026-12-30).
"""

VENDOR = {'name': 'queue-it', 'deployment': 'cloud', 'addon': True,
 'cookies': [r'^QueueITAccepted-SDFrts345E-V3_', r'^Queue-it-'],
 'cname': r'(?:^|[\s.])queue-it\.net(?:\s|$)'}
