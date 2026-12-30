"""Все подходящие сайты сразу: browser_sites <домен или IP>"""
import ipaddress, sys
from common import browser, client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
try:
    kind, value = 'ip', str(ipaddress.ip_address(sys.argv[1]))
except ValueError:
    kind, value = 'domain', c.domain(sys.argv[1])
c.out(browser.lookup_all(kind, value))
