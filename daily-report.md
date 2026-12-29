# Daily check 2026-12-29T11:11:10+00:00

- Latest stable SideStore: `0.7.0-alpha` (2026-09-15T11:12:49Z)
- Base tag in state: `None` / previously seen: `0.7.0-alpha`
- Patch status: applied
- Healthy anisette nodes: ['jkcoxson', 'jkcoxson (Windows ADI)', 'koremi', 'uwucloud']
- Compat verdict (primary): **broken** (was broken) {'anisette_node': 'jkcoxson', 'missing_fields': [], 'grandslam': {'http_status': 200, 'ec': -20970, 'em': 'Your account information was entered incorrectly.', 'note': 'environment rejection: client app identity rejected', 'outcome': 'env_reject', 'requests': 2, 'without_app_identity': {'http_status': 200, 'ec': -20970, 'em': 'Your account information was entered incorrectly.', 'note': 'environment rejection: client app identity rejected', 'outcome': 'env_reject'}}, 'developer_services': 'not probed: no unauthenticated signal'}
- Error counts (48h, secondary): {'-20970': 9, '-29004': 7, '-22410': 0, '-22406': 5, '-80045': 0, '-80046': 0, '-23782': 0, '-45061': 1, '503': 6, '502': 1}

## Signals
- all official anisette nodes down/non-JSON ([('SideStore', 502, 'empty'), ('SideStore (.app)', 502, 'empty'), ('SideStore (.zip)', 502, 'empty'), ('SideStore (.xyz)', 502, 'empty'), ('SideStore (New)', 502, 'empty'), ('SideStore (Windows ADI)', 502, 'empty')])
- compat verdict broken: client_info needs <Mac OS X; normalization (patched code does this); GrandSlam gate: environment rejection: client app identity rejected (ec=-20970, em='Your account information was entered incorrectly.')
