"""leaseweb — platforms vendor signature. See _template.py for the schema.

Leaseweb hosting (dedicated / cloud). Where Leaseweb sets a default reverse DNS it is
`hosted-by.leaseweb.com` (and other `*.leaseweb.com`), in Leaseweb's own zone — so the
PTR means the address is Leaseweb's: an origin (where a host RUNS). Coverage is partial
(many Leaseweb IPs carry no PTR or a customer custom one), but where the PTR is present
it is specific — a custom PTR is a miss, never a false positive. No distinctive header.
"""

VENDOR = {'name': 'leaseweb', 'deployment': 'origin',
 'ptr': r'\.leaseweb\.com(?:\s|$)'}
