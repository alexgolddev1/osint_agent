"""RDAP, DNS и сертификаты домена, затем владелец и порты первых трёх IP."""
import sys
from concurrent.futures import ThreadPoolExecutor
from common import client as c
from common.runner import run

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])
with ThreadPoolExecutor(6) as ex:
    first = {t: ex.submit(run, t, d) for t in ('rdap', 'dns', 'crtsh')}
    report = {t: f.result() for t, f in first.items()}
    a = report['dns'].get('A')
    ips = a[:3] if isinstance(a, list) else []
    second = {i: {t: ex.submit(run, t, i) for t in ('rdap_ip', 'shodan_internetdb')} for i in ips}
    report['ips'] = {i: {t: f.result() for t, f in v.items()} for i, v in second.items()}
names = report['crtsh'].get('names')
if names:
    report['crtsh'].update(names=names[:20], shown=min(len(names), 20))
c.out({'domain': d, **report})
