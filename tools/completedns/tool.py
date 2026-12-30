import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])
c.out(c.get(c.url(f'https://api.completedns.com/v2/dns-history/{d}', key=c.key('COMPLETEDNS_KEY'))))
