"""cloudrity — waf vendor signature. See _template.py for the schema.

Cloudrity (Viettel Cyber Security) — a combined WAF / Anti-DDoS / API / bot /
CDN platform. Protected hosts answer `Server: Cloudrity`; the token is a unique
product name (near-zero collision), so it stands alone as a passive signal even
though it is header-only (LOW confidence). The public block-page fingerprint
(a "Viettel WAF" access-denied page) is a separate --verify-style signal not
encoded here. Observed 2026-12-30.
"""

VENDOR = {'name': 'cloudrity', 'deployment': 'cloud',
 'headers': {'server': r'^cloudrity'}}
