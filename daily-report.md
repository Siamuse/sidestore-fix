# Daily check 2026-12-29T10:56:45+00:00

- Latest stable SideStore: `0.7.0-alpha` (2026-09-15T11:12:49Z)
- Base tag in state: `None` / previously seen: `None`
- Patch status: applied
- Healthy anisette nodes: ['jkcoxson', 'jkcoxson (Windows ADI)', 'koremi', 'uwucloud']
- Compat verdict (primary): **broken** (was None) {'anisette_node': 'jkcoxson', 'missing_fields': [], 'grandslam': {'http_status': None, 'ec': None, 'em': None, 'note': 'network error reaching gsa.apple.com (URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in certificate chain (_ssl.c:1081)>)', 'requests': 1}, 'developer_services': 'not probed: no unauthenticated signal'}
- Error counts (48h, secondary): {'-20970': 9, '-29004': 7, '-22410': 0, '-22406': 5, '-80045': 0, '-80046': 0, '-23782': 0, '-45061': 1, '503': 6, '502': 1}

## Signals
- first stable tag recorded: 0.7.0-alpha (no build triggered)
- all official anisette nodes down/non-JSON ([('SideStore', 502, 'empty'), ('SideStore (.app)', 502, 'empty'), ('SideStore (.zip)', 502, 'empty'), ('SideStore (.xyz)', 502, 'empty'), ('SideStore (New)', 502, 'empty'), ('SideStore (Windows ADI)', 502, 'empty')])
- compat verdict broken: client_info needs <Mac OS X; normalization (patched code does this); GrandSlam gate: network error reaching gsa.apple.com (URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in certificate chain (_ssl.c:1081)>) (ec=None, em=None)
