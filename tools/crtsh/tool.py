import sys, time
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])

def crtsh():
    address = c.url('https://crt.sh/', q=d, output='json')
    for pause in (2, 4, None):  # crt.sh часто отвечает 502, повтор обычно помогает
        try:
            rows = c.get(address, timeout=25)
            return [n for r in rows for n in r['name_value'].split('\n')]
        except SystemExit as e:
            if pause is None or 'HTTPError 5' not in str(e):
                raise
            time.sleep(pause)

try:
    source, names = 'crt.sh', crtsh()
except SystemExit as first:
    source = 'certspotter (неполный список, crt.sh недоступен)'
    try:
        rows = c.get(c.url('https://api.certspotter.com/v1/issuances', domain=d,
                           include_subdomains='true', expand='dns_names'), timeout=12)
    except SystemExit as second:
        sys.exit(f'Источники временно недоступны. crt.sh: {first}; certspotter: {second}')
    names = [n for r in rows for n in r['dns_names']]
names = sorted({n.lower().removeprefix('*.') for n in names if '@' not in n})
names = [n for n in names if n == d or n.endswith('.' + d)]
c.out({'domain': d, 'source': source, 'total': len(names), 'shown': min(len(names), 60), 'names': names[:60]})
