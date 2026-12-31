"""sonicwall — waf vendor signature. See _template.py for the schema.

SonicWall Secure Mobile Access (SMA/SRA) appliances and the SonicOS firewall
SSL-VPN "Virtual Office" portal are the target's own remote-access edge
(an on-prem gateway, the same class as netscaler). The SMA 100 runs a modified
Apache that advertises itself in the HTTP Server banner: the appliance's own
CGI environment exposes SERVER_SOFTWARE="SonicWALL SSL-VPN Web Server"
(observed in Rapid7's CVE-2021-20038 teardown of the SMA 100), and older
SonicOS firewalls answer with `Server: SonicWALL`. The `sonicwall` brand token
appears in no other vendor's banner and in no generic platform marker, so the
header is distinctive and collision-free — the only failure mode is a hardened
appliance that strips the banner (a false negative -> "unknown edge", never a
false positive). Header-class signal (weak weight, correct for a settable
banner); no published edge ranges, so no `nets`/`ranges_complete`.
"""

VENDOR = {'name': 'sonicwall', 'deployment': 'on-prem',
          'headers': {'server': r'sonicwall'}}
