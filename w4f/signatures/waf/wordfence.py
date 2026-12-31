"""wordfence — waf vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'wordfence',
 # 'wordfence' appears in the asset URLs (/wp-content/plugins/wordfence/…) of
 # every live WordPress site running Wordfence, not only its block page, so this
 # marker only indicates a block when the status is a refusal (trap #8).
 'block': {'body': ['wordfence'], 'priority': 51, 'needs_block_status': True},
 'deployment': 'on-prem', 'headers': {'server': 'wf[_-]?waf'}}
