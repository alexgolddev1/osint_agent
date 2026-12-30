import sys
from common import client as c

# команда: (параметр API, проверка ввода)
COMMANDS = {
    "iphistory": ("domain", c.domain),
    "whois": ("domain", c.domain),
    "reverseip": ("host", c.domain),
    "reversewhois": ("q", str),
    "portscan": ("host", c.domain),
}

args = [a for a in sys.argv[1:] if a != "--confirm"]
if len(args) != 2 or args[0] not in COMMANDS:
    sys.exit("Использование: viewdns <" + "|".join(COMMANDS) + "> <значение>")
cmd, value = args
if cmd == "portscan" and "--confirm" not in sys.argv:
    sys.exit("portscan обращается к цели. Если есть разрешение, добавьте --confirm")
param, check = COMMANDS[cmd]
c.out(c.get(c.url(f"https://api.viewdns.info/{cmd}/", **{param: check(value)},
                  apikey=c.key("VIEWDNS_KEY"), output="json")))
