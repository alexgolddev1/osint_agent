import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
ip = c.ip(sys.argv[1])
c.out(c.get(c.url(f'https://api.ipinfo.io/lite/{ip}', token=c.key('IPINFO_TOKEN'))))
