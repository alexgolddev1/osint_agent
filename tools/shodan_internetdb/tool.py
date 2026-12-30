import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
c.out(c.get('https://internetdb.shodan.io/' + c.ip(sys.argv[1])))
