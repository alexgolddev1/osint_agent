import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
c.out(c.get('https://rdap.org/domain/' + c.domain(sys.argv[1])))
