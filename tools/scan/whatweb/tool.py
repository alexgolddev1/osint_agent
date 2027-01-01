"""Определение технологий сайта через WhatWeb.

WhatWeb резолвит сам и не умеет штатно пиннить IP, а сервер за split-horizon DNS резолвит имя
во внутренний адрес. Поэтому цель резолвим в публичный IPv4 (dns.google) и бьём прямо по нему,
передавая имя хоста в заголовке Host. parse() вынесен отдельно и тестируется без бинарника.
"""
import json
import subprocess
import sys

from common import client as c

TIMEOUT = 80


def parse(host, data):
    entries = data if isinstance(data, list) else [data]
    techs, status = {}, None
    for e in entries:
        if not isinstance(e, dict):
            continue
        status = e.get("http_status") or status
        for name, info in (e.get("plugins") or {}).items():
            versions = info.get("version") or [] if isinstance(info, dict) else []
            techs.setdefault(name, [])
            for ver in versions:
                if ver and ver not in techs[name]:
                    techs[name].append(str(ver))
    technologies = [f"{n} {' '.join(v)}".strip() for n, v in sorted(techs.items())]
    return {"target": host, "http_status": status, "technologies": technologies[:60],
            "note": "Определение технологий (WhatWeb). Тестируйте только свои системы или с письменного разрешения."}


def scan(target):
    host = c.host(target)
    ip = c.resolve_public(host)  # прибиваем к публичному IP, Host = имя хоста
    args = ["whatweb", "--quiet", "--no-errors", "--color=never", "--max-threads=1",
            "--open-timeout=15", "--read-timeout=20", "--log-json=-",
            f"--header=Host: {host}", f"https://{ip}/"]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        sys.exit("превышено время whatweb")
    except FileNotFoundError:
        sys.exit("whatweb не установлен в контейнере")
    text = out.stdout.strip()
    data = None
    if text:
        try:
            data = json.loads(text)
        except ValueError:
            data = [json.loads(ln) for ln in text.splitlines() if ln.strip().startswith("{")]
    if not data:
        sys.exit((out.stderr.strip().splitlines() or ["цель не ответила"])[-1][:200])
    return parse(host, data)


def main(target):
    c.out(scan(c.host(target)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py <домен или IP>")
    main(sys.argv[1])
