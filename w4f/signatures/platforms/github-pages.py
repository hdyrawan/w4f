"""github-pages — platforms vendor signature. See _template.py for the schema.

GitHub Pages. Answers `Server: GitHub.com` with `x-github-request-id`, served
through Fastly; customers CNAME to `<owner>.github.io`. Verified on several
customer sites (2026-12-30). github.com itself sends the same headers, so they
are gated on a Pages address or CNAME.
nets: the `pages` list at api.github.com/meta.
"""

VENDOR = {'name': 'github-pages', 'deployment': 'cloud',
 'headers': {'server': r'^github\.com$', 'x-github-request-id': None},
 'cname': r'\.github\.io(?:\s|$)',
 'requires': [{'kind': 'cname', 're': r'\.github\.io(?:\s|$)'},
              {'kind': 'netblock', 'nets': [
               '185.199.108.153/32', '185.199.109.153/32', '185.199.110.153/32',
               '185.199.111.153/32', '192.30.252.153/32', '192.30.252.154/32',
               '2606:50c0:8000::153/128', '2606:50c0:8001::153/128',
               '2606:50c0:8002::153/128', '2606:50c0:8003::153/128',]}],
 'nets': [
  '185.199.108.153/32', '185.199.109.153/32', '185.199.110.153/32',
  '185.199.111.153/32', '192.30.252.153/32', '192.30.252.154/32',
  '2606:50c0:8000::153/128', '2606:50c0:8001::153/128', '2606:50c0:8002::153/128',
  '2606:50c0:8003::153/128',
 ]}
