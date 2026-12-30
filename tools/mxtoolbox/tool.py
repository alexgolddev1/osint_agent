import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])
c.out(c.get(c.url('https://api.mxtoolbox.com/api/v1/Lookup/mx', argument=d), {'Authorization': c.key('MXTOOLBOX_KEY')}))
