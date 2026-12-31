"""scaleway — platforms vendor signature. See _template.py for the schema.

Scaleway cloud hosting. The default reverse DNS for an Instance lives in Scaleway's
own `scw.cloud` zone — `<dashed-ip>.instances.scw.cloud`. The reverse zone for an IP
is controlled by its owner, so a `scw.cloud` PTR means the address is Scaleway's: an
origin (where a host RUNS, not what fronts it). A customer custom PTR won't match
(false negative, never a false positive). Kept to `scw.cloud` (Scaleway Cloud), not
the Online.net/Dedibox `poneytelecom.eu` parent-infra domain. No distinctive header.
"""

VENDOR = {'name': 'scaleway', 'deployment': 'origin',
 'ptr': r'\.scw\.cloud(?:\s|$)'}
