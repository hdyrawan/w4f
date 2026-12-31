"""yandex — cdn vendor signature. See _template.py for the schema.

Yandex serves its own properties (yandex.com / yandex.ru, ya.ru) from its own
edge on AS13238. The reverse DNS of every edge address is yandex.ru / yandex.net,
a Yandex-controlled PTR that a non-Yandex host cannot present. The signature keys
on that PTR rather than the AS netblock on purpose: a Yandex Cloud CUSTOMER VM is
an origin in the same AS and must not be mislabelled as the Yandex edge, and the
PTR distinguishes them (Yandex's own front end answers yandex.ru/.net; a customer
resource does not). The anchors reject an attacker-appended suffix
(yandex.ru.evil.com) and a non-boundary prefix (notyandex.ru). Observed on
Yandex's own properties. Parallel to baidu-bfe (a search engine's own front end).
"""

VENDOR = {'name': 'yandex', 'deployment': 'cloud',
 'ptr': r'(?:^|\.)yandex\.(?:ru|net)(?:\s|$)'}
