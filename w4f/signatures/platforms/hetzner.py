"""hetzner — platforms vendor signature. See _template.py for the schema.

Hetzner hosting (Cloud / dedicated). The default reverse DNS lives in Hetzner's
own `your-server.de` zone — a cloud IP is `static.<reversed-ip>.clients.your-server.de`.
The reverse zone for an IP is controlled by the IP's owner, so a `your-server.de`
PTR means the address is Hetzner's: an origin (where a host RUNS). A customer custom
PTR simply won't match (false negative, never a false positive). No distinctive HTTP
header.
"""

VENDOR = {'name': 'hetzner', 'deployment': 'origin',
 'ptr': r'\.your-server\.de(?:\s|$)'}
