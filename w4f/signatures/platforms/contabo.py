"""contabo — platforms vendor signature. See _template.py for the schema.

Contabo hosting (budget VPS / dedicated). The default reverse DNS lives in Contabo's
own `contaboserver.net` zone — a VPS is `vmi<n>.contaboserver.net`. The reverse zone
for an IP is controlled by its owner, so a `contaboserver.net` PTR means the address
is Contabo's: an origin (where a host RUNS, not what fronts it). A customer custom
PTR won't match (false negative, never a false positive). No distinctive header.
"""

VENDOR = {'name': 'contabo', 'deployment': 'origin',
 'ptr': r'\.contaboserver\.net(?:\s|$)'}
