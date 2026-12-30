import sys
from common import client as c

if len(sys.argv) < 2:
    sys.exit('Не указан аргумент')
d = c.domain(sys.argv[1])
while True:
    try:
        c.out(c.get('https://rdap.org/domain/' + d))
        break
    except SystemExit as e:  # у поддомена нет своей регистрации, ищем у родителя
        if 'HTTPError 404' not in str(e) or d.count('.') < 2:
            raise
        d = d.split('.', 1)[1]
