"""linode — platforms vendor signature. See _template.py for the schema.

Linode (Akamai Connected Cloud) hosting. The default reverse DNS lives in Linode's
own zones — current `<dashed-ip>.ip.linodeusercontent.com`, legacy
`li<n>-<n>.members.linode.com`. The reverse zone for an IP is controlled by its
owner, so either PTR means the address is Linode's: an origin (where a host RUNS,
not what fronts it). A customer custom PTR simply won't match (false negative, never
a false positive). Distinct from the `akamai` CDN signature (different domains): this
is Akamai's IaaS, not the Akamai edge.
"""

VENDOR = {'name': 'linode', 'deployment': 'origin',
 'ptr': r'\.(?:ip\.linodeusercontent\.com|members\.linode\.com)(?:\s|$)'}
