import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
c.out(c.get('https://rdap.org/ip/' + c.ip(sys.argv[1])))
