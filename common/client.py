"""Общие функции: проверка ввода, HTTP, кэш."""
import hashlib, ipaddress, json, os, re, sys, time, urllib.parse, urllib.request
from pathlib import Path

CACHE = Path(os.getenv("CACHE_DIR", "cache"))
CACHE_TTL = int(os.getenv("CACHE_TTL", "86400"))  # секунды

def domain(v):
    v = v.strip().lower().rstrip(".")
    try:
        v = v.encode("idna").decode()
    except UnicodeError:
        sys.exit("Нужен домен, например example.com")
    if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z][a-z0-9-]+", v):
        sys.exit("Нужен домен, например example.com")
    return v

def ip(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        sys.exit("Нужен IP-адрес")

def file_hash(v):
    v = v.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", v):
        sys.exit("Нужен хеш MD5, SHA-1 или SHA-256")
    return v

def host(v):
    """Домен или IP — для инструментов, работающих с обоими."""
    v = v.strip()
    try:
        return ip(v)
    except SystemExit:
        return domain(v)

def cve(v):
    """Идентификатор CVE. Это публичный номер уязвимости, а не цель, поэтому к области не привязан."""
    v = v.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", v):
        sys.exit("Нужен идентификатор CVE, например CVE-2021-44228")
    return v

def resolve_public(target):
    """Домен или IP → публичный IPv4 через dns.google (а не локальный резолвер сервера).
    Активным инструментам это не даёт split-horizon DNS увести проверку во внутреннюю сеть;
    внутренние и зарезервированные адреса отклоняются."""
    target = host(target)
    try:
        if ipaddress.ip_address(target).is_global:
            return target
        sys.exit(f"{target} — внутренний или зарезервированный адрес, запрос отклонён")
    except ValueError:
        pass
    answer = get(url("https://dns.google/resolve", name=target, type="A"), timeout=15).get("Answer") or []
    for a in answer:
        if a.get("type") == 1:
            try:
                if ipaddress.ip_address(a["data"]).is_global:
                    return a["data"]
            except ValueError:
                pass
    sys.exit(f"{target}: публичный IPv4 не найден (возможно внутренняя DNS-запись). Запрос отклонён")

def key(name):
    v = os.getenv(name)
    if not v:
        sys.exit(f"Не задан ключ {name} (файл .env)")
    return v

def url(base, **params):
    return base + "?" + urllib.parse.urlencode(params)

def get(address, headers=None, timeout=30, before=None):
    """Возвращает JSON из кэша или запроса. Ключи в вывод не попадают. before вызывается перед настоящим запросом."""
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / (hashlib.sha256(address.encode()).hexdigest() + ".json")
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text(encoding="utf-8"))
    if before:
        before()
    req = urllib.request.Request(address, headers={"User-Agent": "osint-toolkit/0.1", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
    except Exception as e:
        sys.exit(f"Ошибка запроса: {type(e).__name__} {getattr(e, 'code', '')}".strip())
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return data

def post(address, body, headers=None, timeout=30, before=None):
    """POST JSON с кэшем на 24ч. Ключ кэша учитывает тело запроса; заголовки (в т.ч. ключи API)
    в ключ и в кэш не попадают. Возвращает разобранный JSON."""
    CACHE.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(body, sort_keys=True, ensure_ascii=False)
    path = CACHE / (hashlib.sha256((address + "\n" + raw).encode()).hexdigest() + ".json")
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text(encoding="utf-8"))
    if before:
        before()
    req = urllib.request.Request(address, data=raw.encode("utf-8"), method="POST",
                                 headers={"User-Agent": "osint-toolkit/0.1",
                                          "Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
    except Exception as e:
        sys.exit(f"Ошибка запроса: {type(e).__name__} {getattr(e, 'code', '')}".strip())
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return data

def out(data):
    print(json.dumps(data, ensure_ascii=False, indent=2))

def link(v):
    """Проверяет ссылку http(s) и возвращает её без изменений пути."""
    v = v.strip()
    p = urllib.parse.urlsplit(v)
    if p.scheme not in ("http", "https") or p.username or not p.hostname:
        sys.exit("Нужна ссылка http:// или https://")
    try:
        ipaddress.ip_address(p.hostname)
    except ValueError:
        domain(p.hostname)
    return v

def cached(name, make):
    """Кэш для результатов браузера. Ошибки не сохраняются."""
    path = CACHE / (hashlib.sha256(name.encode()).hexdigest() + ".json")
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text(encoding="utf-8"))
    data = make()
    if "error" not in data:
        CACHE.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    return data
