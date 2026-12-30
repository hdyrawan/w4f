"""imunify360 — waf vendor signature. See _template.py for the schema.

Imunify360 WebShield (CloudLinux), a host-level WAF/anti-bot common on
cPanel/Plesk servers. Its generated splash/block page carries
`Powered by Imunify360` / `imunify360` markers; the `imunify360-webshield`
Server token appears mainly on those generated pages (origin Server is passed
through otherwise), so the block-page body is the reliable signal.
Verified from CloudLinux docs (2026-12-30).
"""

VENDOR = {'name': 'imunify360', 'deployment': 'on-prem',
 'block': {'body_any': ['imunify360', 'powered by imunify360',
                        'protected by imunify360'], 'priority': 55},
 'headers': {'server': r'imunify360-webshield'}}
