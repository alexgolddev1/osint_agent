import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
c.out(c.get('http://freeapi.ipip.net/' + c.ip(sys.argv[1])))
