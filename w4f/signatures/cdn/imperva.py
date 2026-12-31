"""imperva — cdn vendor signature. See _template.py for the schema."""

# nets: published at my.imperva.com/api/integration/v1/ips (2026-12-30).
VENDOR = {'name': 'imperva',
 # Imperva ships TWO different block pages. SecureSphere (the on-prem
 # appliance) answers 200 OK with <title>Error</title> + "The incident ID
 # is", so only --verify reaches it and the generic title needs a body pair.
 # Incapsula (cloud) is the incap_ses/incapsula shape. Observed directly.
 'block': [{'title': r'.*', 'body': ['incident id'],
            'body_any': ["this page can't be displayed",
                         'contact support for additional information'],
            'deployment': 'on-prem', 'priority': 60},
           {'body_any': ['incapsula'], 'deployment': 'cloud', 'priority': 61},
           {'head': ['incap_ses'], 'deployment': 'cloud', 'priority': 62}],
 'headers': {'x-iinfo': None, 'x-cdn': 'incap|imperva', 'server': 'imperva'},
 'cookies': ['^incap_ses', '^visid_incap', '^incap_visid_'],
 'cert': 'imperva',
 'cname': r'(?:^|[\s.])(?:incapdns|impervadns)\.[a-z]{2,}(?:\s|$)',
 'ptr': r'(?:^|[\s.])(?:ip\.)?incapdns\.net(?:\s|$)',
 'nets': [
  '45.60.0.0/16', '45.64.64.0/22', '45.223.0.0/16', '103.28.248.0/22',
  '107.154.0.0/16', '131.125.128.0/17', '149.126.72.0/21', '185.11.124.0/22',
  '192.230.64.0/18', '198.143.32.0/19', '199.83.128.0/21', '2a02:e980::/29',
 ]}
