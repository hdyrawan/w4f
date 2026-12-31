"""janusec — waf vendor signature. See _template.py for the schema.

JANUSEC Application Gateway (github.com/Janusec/janusec, Go) — a self-hosted
reverse proxy + WAF + "5-Second Shield" + CC-defense + OAuth gateway. It sits in
front of an origin, so it is modelled on-prem (cf. anubis / chaitin-safeline),
not as a cloud add-on. Written from scratch from the vendor's own v1.6.1 source;
no detection code borrowed.

Three vendor-unique, primary-sourced markers (brand token in each -> near-zero
collision):
  - HEADER (passive): Janusec rewrites the origin's `X-Powered-By` value to the
    literal `Janusec` on every proxied response that carries one
    (gateway/gateway_response.go: `if xPoweredBy != "" { Set("X-Powered-By",
    "Janusec") }`). Exact value, so `^janusec$`. Fires only when the backend
    emits X-Powered-By (PHP/Express/ASP.NET) -> a static/nginx origin behind
    Janusec is a false NEGATIVE ("unknown edge"), never a false positive.
  - COOKIE (passive): the gorilla CookieStore session `janusec-token`
    (gateway/gateway.go, gateway/shield.go) is set on shield/OAuth/CC/captcha
    responses. Lowercase, exact (trap #13). NOT the admin console's generic
    `sessionid` cookie (usermgmt/*), which collides with countless apps.
  - BLOCK PAGE (--verify): the default 403 block_html (data/setting.go) renders
    "... by Janusec Application Gateway". Brand-distinctive; only on the refusal
    page, so no `needs_block_status`. The 5-Second Shield interstitial is served
    200 with the `janusec-token` cookie, so the cookie is the passive catch
    there and the block string is the --verify catch.

Documentary (vendor source v1.6.1, verified 2026-12-31); no netblock/PTR claim.
"""

VENDOR = {'name': 'janusec', 'deployment': 'on-prem',
          'headers': {'x-powered-by': r'^janusec$'},
          'cookies': [r'^janusec-token='],
          'block': {'body_any': ['by janusec application gateway'],
                    'priority': 46}}
