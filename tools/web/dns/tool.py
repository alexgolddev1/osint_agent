import sys
from concurrent.futures import ThreadPoolExecutor
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])

def ask(name, kind):
    r = c.get(c.url('https://dns.google/resolve', name=name, type=kind))
    if r.get('Status') not in (0, 3):
        return {'error': f"DNS status {r.get('Status')}"}
    code = {'A': 1, 'AAAA': 28, 'MX': 15, 'NS': 2, 'TXT': 16}[kind]
    return [a['data'] for a in r.get('Answer') or [] if a.get('type') == code][:20]

jobs = {'A': (d, 'A'), 'AAAA': (d, 'AAAA'), 'MX': (d, 'MX'), 'NS': (d, 'NS'),
        'TXT': (d, 'TXT'), 'DMARC': ('_dmarc.' + d, 'TXT')}
with ThreadPoolExecutor(6) as ex:
    futures = {k: ex.submit(ask, *v) for k, v in jobs.items()}
    c.out({'domain': d, **{k: f.result() for k, f in futures.items()}})
