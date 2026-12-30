"""f5-distributed-cloud — cdn vendor signature. See _template.py for the schema.

F5 Distributed Cloud (F5 XC, formerly Volterra). Customers delegate to
`ves-io-<uuid>.ac.vh.ves.io` (ves = Volterra Edge Services, F5's own domain);
the edge answers `Server: volt-adc` (Volterra ADC) and stamps the serving
region in `x-volterra-location`. All three are F5-exclusive. Observed on many
customer sites (2026-12-30). On-prem BIG-IP ASM is the separate `f5` signature;
this is the cloud WAF/CDN, which a TS cookie alone would mislabel as that.
"""

VENDOR = {'name': 'f5-distributed-cloud', 'deployment': 'cloud',
 'headers': {'server': r'^volt-adc$', 'x-volterra-location': None},
 'cname': r'(?:^|[\s.])ves\.io(?:\s|$)',
 # volt-adc and x-volterra-location are F5-exclusive, not generic headers,
 # so a header-only match is still a confident attribution, not a weak tie.
 'weights': {'headers': 20}}
