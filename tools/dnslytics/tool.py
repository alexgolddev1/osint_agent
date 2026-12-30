import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
if len(sys.argv) != 3 or sys.argv[1] not in ('adsense', 'ganalytics', 'ip', 'mx', 'ns'):
    sys.exit('Использование: dnslytics <adsense|ganalytics|ip|mx|ns> <id>')
import urllib.parse
ident = urllib.parse.quote(sys.argv[2], safe='')
c.out(c.get(c.url(f'https://api.dnslytics.net/v1/reversehistory/{sys.argv[1]}/{ident}', apikey=c.key('DNSLYTICS_KEY'))))
