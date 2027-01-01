"""Активный HTTP-фингерпринт через httpx (ProjectDiscovery).

Чтобы split-horizon DNS сервера не увёл проверку во внутреннюю сеть, httpx резолвит цель через
публичные DNS (-r), а код заранее проверяет через dns.google, что цель публичная. parse()
вынесен отдельно и тестируется без бинарника.
"""
import json
import subprocess
import sys

from common import client as c

TIMEOUT = 80
RESOLVERS = "1.1.1.1,8.8.8.8"


def parse(host, lines):
    results = []
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        results.append({
            "url": d.get("url"), "status": d.get("status_code"),
            "title": d.get("title"), "webserver": d.get("webserver"),
            "tech": d.get("tech") or d.get("technologies") or [],
            "ip": next(iter(d.get("a") or []), None),
            "content_type": d.get("content_type"), "location": d.get("location"),
        })
    return {"target": host, "results": results,
            "note": "Активный HTTP-фингерпринт. Тестируйте только свои системы или с письменного разрешения."}


def probe(target):
    host = c.host(target)
    c.resolve_public(host)  # guard: отклонить внутренний адрес (httpx сам резолвит через -r)
    args = ["httpx", "-silent", "-json", "-no-color", "-title", "-tech-detect",
            "-status-code", "-web-server", "-content-type", "-location", "-a",
            "-follow-host-redirects", "-timeout", "15", "-r", RESOLVERS, "-u", host]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        sys.exit("превышено время httpx")
    except FileNotFoundError:
        sys.exit("httpx не установлен в контейнере")
    lines = [ln for ln in out.stdout.splitlines() if ln.strip().startswith("{")]
    if not lines:
        err = (out.stderr.strip().splitlines() or ["цель не ответила по HTTP/HTTPS"])[-1]
        sys.exit(err[:200])
    return parse(host, lines)


def main(target):
    c.out(probe(c.host(target)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py <домен или IP>")
    main(sys.argv[1])
