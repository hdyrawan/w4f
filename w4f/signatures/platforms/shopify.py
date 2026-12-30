"""shopify — platforms vendor signature. See _template.py for the schema.

Shopify storefronts. Answer `Powered-By: Shopify` and set `_shopify_*` cookies;
customers CNAME to `shops.myshopify.com`. Verified on several customer stores
(2026-12-30). Traffic passes through Cloudflare, so Cloudflare headers appear too.
nets: the storefront /24, registered to Shopify (ARIN).
"""

VENDOR = {'name': 'shopify', 'deployment': 'cloud',
 'headers': {'powered-by': r'^shopify\b', 'x-shopid': None, 'shopify-complexity-score': None},
 'cookies': [r'^_shopify_'],
 'cname': r'\.myshopify\.com(?:\s|$)',
 'runs_on': ['cloudflare'],
 'nets': [
  '23.227.38.0/24',
 ]}
