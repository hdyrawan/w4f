"""bytedance — platforms vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'bytedance', 'deployment': 'cloud',
 'headers': {'server': r'^tlb(?:/|$)',
             'x-tt-logid': None,
             'x-tt-trace-id': None,
             'x-bytefaas-request-id': None},
 'cname': r'(?:^|[\s.])(?:bytecdn|byteimg|byteacctimg|tikcdn|tiktokcdn|bytedns1)[a-z0-9-]*\.[a-z]{2,}(?:\.[a-z]{2,})?(?:\s|$)'}
