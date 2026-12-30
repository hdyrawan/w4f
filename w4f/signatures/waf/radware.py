"""radware — waf vendor signature. See _template.py for the schema.

On-prem Radware: Alteon ADC / AppWall. The `rdwr` Server token is shared
across Radware's on-prem line, so it stays here; the cloud service is the
separate radware-cloud signature, gated on the radwarecloud.net CNAME.
"""

VENDOR = {'name': 'radware', 'deployment': 'on-prem',
 'headers': {'x-radware-*': None, 'server': 'radware|appwall|^rdwr$'},
 'cookies': ['^mpev_']}
