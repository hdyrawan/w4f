"""nsfocus — waf vendor signature. See _template.py for the schema.

NSFOCUS WAF. Its appliances/cloud answer with `Server: NSFocus`. The brand
token is distinctive, but it is a Server header only — a weak, spoofable and
strippable signal, so it scores low on its own. Verified 2026-12-30.
"""

VENDOR = {'name': 'nsfocus', 'deployment': 'on-prem',
 'headers': {'server': r'nsfocus'}}
