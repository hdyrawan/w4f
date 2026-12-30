"""keycdn — cdn vendor signature. See _template.py for the schema."""

# KeyCDN's published prefixes are its origin-shield servers, not the edge
# addresses that visitors reach, so they are not used as `nets`.
VENDOR = {'name': 'keycdn', 'deployment': 'cloud', 'headers': {'server': 'keycdn'},
 'cname': r'(?:^|[\s.])kxcdn\.com(?:\s|$)'}
