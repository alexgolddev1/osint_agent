import sys
from common import browser, client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
data = browser.read_page(c.link(sys.argv[1]))
if 'error' in data:
    sys.exit(data['error'])
c.out(data)
