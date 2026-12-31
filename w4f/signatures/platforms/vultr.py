"""vultr — platforms vendor signature. See _template.py for the schema.

Vultr hosting. The default reverse DNS lives in Vultr's own zones — current
`<dotted-ip>.vultrusercontent.com`, legacy `<dotted-ip>.choopa.net` (Choopa LLC is
Vultr's operating company). The reverse zone for an IP is controlled by its owner,
so either PTR means the address is Vultr's: an origin (where a host RUNS, not what
fronts it). A customer custom PTR simply won't match (false negative, never a false
positive). No distinctive HTTP header.
"""

VENDOR = {'name': 'vultr', 'deployment': 'origin',
 'ptr': r'\.(?:vultrusercontent\.com|choopa\.net)(?:\s|$)'}
