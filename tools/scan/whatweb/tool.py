"""Определение технологий сайта через WhatWeb.

WhatWeb резолвит сам и не умеет штатно пиннить IP. Прямой запрос к https://IP/ ломает TLS (SNI=IP →
handshake failure на любом vhost с сертификатом), а системный резолвер за split-horizon DNS отдаёт
внутренний адрес. Решение: проверяем цель через dns.google (c.resolve_public), временно прописываем
host → публичный IP в /etc/hosts под блокировкой и бьём по имени хоста (корректные SNI/Host/сертификат),
затем запись снимаем. parse() вынесен отдельно и тестируется без бинарника.
"""
import json
import os
import subprocess
import sys

from common import client as c

TIMEOUT = 80
HOSTS = "/etc/hosts"
LOCK = "/tmp/osint-hosts.lock"


def _pin(ip, host):
    """Добавляет host → публичный IP в /etc/hosts под flock. Возвращает свою строку для снятия."""
    import fcntl
    line = f"{ip}\t{host}  # osint-whatweb-{os.getpid()}\n"
    with open(LOCK, "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        with open(HOSTS, "a") as f:
            f.write(line)
    return line


def _unpin(line):
    """Снимает ровно свою строку (уникальный маркер по pid), не трогая чужие."""
    import fcntl
    try:
        with open(LOCK, "w") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            with open(HOSTS) as f:
                data = f.read()
            if line in data:
                with open(HOSTS, "w") as f:
                    f.write(data.replace(line, "", 1))
    except OSError:
        pass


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
    ip = c.resolve_public(host)  # проверяем публичность и пиннимся к этому IP через /etc/hosts
    args = ["whatweb", "--quiet", "--no-errors", "--color=never", "--max-threads=1",
            "--open-timeout=15", "--read-timeout=20", "--log-json=-", f"https://{host}/"]
    pinned = _pin(ip, host)
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        sys.exit("превышено время whatweb")
    except FileNotFoundError:
        sys.exit("whatweb не установлен в контейнере")
    finally:
        _unpin(pinned)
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
