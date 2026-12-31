"""cloudflare — cdn vendor signature. See _template.py for the schema."""

# nets: published at www.cloudflare.com/ips-v4 and /ips-v6 (2026-12-30).
# ranges_complete: this is the vendor's FULL edge range list (authoritative,
# refreshed by scripts/check_ranges.py) — a header-only match off these ranges
# off these ranges cannot be confirmed as this edge (set header,
# misconfiguration, or an uncommon edge IP such as BYOIP).
VENDOR = {'name': 'cloudflare',
 'block': {'title': r'attention required', 'body': ['cloudflare'], 'priority': 40}, 'deployment': 'cloud', 'ranges_complete': True,
 'headers': {'server': 'cloudflare',
             'cf-ray': None,
             'cf-cache-status': None,
             'cf-mitigated': 'challenge|blocked'},
 'cookies': ['^__cfduid=', '^__cf_bm=', '^_cfuvid=', '^cf_chl_', '^cf_turnstile_'],
 'cert': 'cloudflare',
 'cname': r'(?:^|\.)cloudflare\.(?:net|com)(?:\s|$)',
 # ECH public_name (HTTPS RR, RFC 9460): the ECH edge Cloudflare publishes.
 'ech': r'(?:^|\.)cloudflare-ech\.com(?:\s|$)',
 'ptr': r'(?:^|[\s.])cloudflare',
 'nets': [
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/13',
  '104.24.0.0/14', '108.162.192.0/18', '131.0.72.0/22', '141.101.64.0/18',
  '162.158.0.0/15', '172.64.0.0/13', '173.245.48.0/20', '188.114.96.0/20',
  '190.93.240.0/20', '197.234.240.0/22', '198.41.128.0/17', '2400:cb00::/32',
  '2405:8100::/32', '2405:b500::/32', '2606:4700::/32', '2803:f800::/32',
  '2a06:98c0::/29', '2c0f:f248::/32',
 ]}
