"""netscaler — waf vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'netscaler', 'deployment': 'on-prem',
 'headers': {'server': r'^ns_[a-z]|netscaler',  # ^-anchored: bare 'ns_' matched dns_/mod_dns substrings
             'via': r'\bns-cache',
             'cneonction': None,
             'nncoection': None},
 'cookies': ['^ns_af=', '^citrix_ns_id', '^NSC_']}
