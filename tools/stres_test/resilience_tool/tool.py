"""Контролируемая проверка устойчивости и доступности СВОЕГО сервиса.

Лимиты зашиты и не настраиваются: короткая длительность, низкая конкурентность, потолок
запросов и соединений. Это диагностика (есть ли rate limit/WAF, как растут задержки, держит
ли сервер медленных клиентов), а не нагрузка на отказ. Цель резолвим в ПУБЛИЧНЫЙ IPv4 через
dns.google и ходим по закреплённому IP с Host/SNI — чтобы не уйти во внутреннюю сеть.
"""
import ipaddress
import socket
import ssl
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from common import client as c

# --- жёсткие лимиты (нельзя превысить ни из какого режима) ---
MAX_DURATION = 8        # секунд на один прогон
MAX_CONN = 16           # одновременных соединений
MAX_REQUESTS = 300      # всего запросов за запуск
TARGET_RPS = 30         # потолок скорости для http_load_test
REQ_TIMEOUT = 10        # таймаут одного запроса
SLOW_CONN = 10          # медленных соединений (slowloris/slow_read)
SLOW_SECS = 8           # сколько держать медленные соединения
DRIBBLE = 2             # интервал подачи медленных заголовков

_count = 0


def resolve(host):
    try:
        if not ipaddress.ip_address(host).is_global:
            sys.exit(f"{host} — внутренний или зарезервированный адрес, проверка отклонена")
        return host
    except ValueError:
        pass
    answer = c.get(c.url("https://dns.google/resolve", name=host, type="A"), timeout=15).get("Answer") or []
    for a in answer:
        if a.get("type") == 1:
            try:
                if ipaddress.ip_address(a["data"]).is_global:
                    return a["data"]
            except ValueError:
                pass
    sys.exit(f"{host}: публичный IPv4 не найден (возможно внутренняя DNS-запись). Проверка отклонена")


def open_sock(ip, tls, host, timeout=REQ_TIMEOUT):
    raw = socket.create_connection((ip, 443 if tls else 80), timeout=timeout)
    if not tls:
        return raw
    ctx = ssl._create_unverified_context()
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx.wrap_socket(raw, server_hostname=host)


def request_bytes(host, keepalive=False):
    conn = "keep-alive" if keepalive else "close"
    return (f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: osint-toolkit/0.1\r\n"
            f"Accept: */*\r\nConnection: {conn}\r\n\r\n").encode()


def read_status(sock):
    """Читает строку статуса и, при keep-alive, тело по Content-Length, чтобы освободить соединение."""
    sock.settimeout(REQ_TIMEOUT)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)
    line = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
    status = 0
    parts = line.split()
    if len(parts) >= 2 and parts[1].isdigit():
        status = int(parts[1])
    length = 0
    for h in head[0].split(b"\r\n"):
        if h.lower().startswith(b"content-length:"):
            try:
                length = int(h.split(b":", 1)[1].strip())
            except ValueError:
                length = 0
    body = head[1] if len(head) > 1 else b""
    while len(body) < length and length < 1_000_000:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return status


def one(ip, tls, host):
    """Один GET /. Возвращает (status|None, elapsed, error|None)."""
    global _count
    if _count >= MAX_REQUESTS:
        return None, 0.0, "budget"
    _count += 1
    start = time.monotonic()
    try:
        sock = open_sock(ip, tls, host)
    except (OSError, ssl.SSLError) as e:
        return None, time.monotonic() - start, type(e).__name__
    try:
        sock.sendall(request_bytes(host))
        status = read_status(sock)
        return status, time.monotonic() - start, None
    except (OSError, ssl.SSLError) as e:
        return None, time.monotonic() - start, type(e).__name__
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_load(ip, tls, host, total, concurrency, target_rps=None, max_seconds=MAX_DURATION):
    """Ограниченная серия запросов. Возвращает список (status, elapsed, error)."""
    total = min(total, MAX_REQUESTS - _count)
    concurrency = min(concurrency, MAX_CONN)
    results = []
    if total <= 0:
        return results
    deadline = time.monotonic() + min(max_seconds, MAX_DURATION)
    interval = 1.0 / target_rps if target_rps else 0
    with ThreadPoolExecutor(concurrency) as ex:
        futures = []
        for _ in range(total):
            if time.monotonic() >= deadline:
                break
            futures.append(ex.submit(one, ip, tls, host))
            if interval:
                time.sleep(interval)
        for f in as_completed(futures):
            results.append(f.result())
    return results


def latency(results):
    oks = sorted(e for s, e, err in results if err is None)
    if not oks:
        return {}

    def pct(p):
        return round(oks[min(len(oks) - 1, int(len(oks) * p))] * 1000)

    return {"p50_ms": pct(0.50), "p95_ms": pct(0.95), "p99_ms": pct(0.99), "max_ms": round(max(oks) * 1000)}


def tally(results):
    codes, errors = {}, {}
    for s, e, err in results:
        if err and err != "budget":
            errors[err] = errors.get(err, 0) + 1
        elif s:
            codes[str(s)] = codes.get(str(s), 0) + 1
    return codes, errors


def scheme(ip, host):
    """Определяем https/http по одному пробному запросу."""
    for tls in (True, False):
        s, _, err = one(ip, tls, host)
        if err is None and s:
            return tls
    sys.exit(f"{host}: сервис не ответил по HTTP/HTTPS на публичном IP {ip}")


def mode_rate_limit(ip, tls, host):
    res = run_load(ip, tls, host, total=60, concurrency=6, max_seconds=5)
    codes, errors = tally(res)
    limited = any(int(c_) in (429, 503) for c_ in codes) or any(int(c_) == 403 for c_ in codes)
    return {"requests_sent": len(res), "status_codes": codes, "errors": errors,
            "latency_ms": latency(res), "rate_limited": limited,
            "verdict": ("замечены коды ограничения (429/503/403) — вероятно есть rate limit или WAF"
                        if limited else "ограничения при коротком всплеске не замечены")}


def mode_load(ip, tls, host):
    res = run_load(ip, tls, host, total=MAX_REQUESTS, concurrency=8, target_rps=TARGET_RPS)
    codes, errors = tally(res)
    ok = sum(codes.get(str(x), 0) for x in range(200, 400))
    return {"requests_sent": len(res), "status_codes": codes, "errors": errors,
            "latency_ms": latency(res),
            "success_rate": round(ok / len(res), 3) if res else 0,
            "verdict": "короткий нагрузочный замер выполнен"}


def mode_burst(ip, tls, host):
    res = run_load(ip, tls, host, total=50, concurrency=MAX_CONN, max_seconds=5)
    codes, errors = tally(res)
    return {"requests_sent": len(res), "status_codes": codes, "errors": errors,
            "latency_ms": latency(res),
            "verdict": "пиковый всплеск выполнен; смотрите рост задержек и долю ошибок"}


def mode_concurrency(ip, tls, host):
    levels = {}
    for lvl in (1, 2, 4, 8, 16):
        if lvl > MAX_CONN or _count >= MAX_REQUESTS:
            break
        res = run_load(ip, tls, host, total=lvl * 2, concurrency=lvl, max_seconds=3)
        oks = [e for s, e, err in res if err is None]
        levels[str(lvl)] = round(statistics.median(oks) * 1000) if oks else None
    base = next((v for v in levels.values() if v), None)
    degrade = next((lvl for lvl, v in levels.items() if base and v and v > base * 2), None)
    return {"median_latency_ms_by_concurrency": levels, "requests_sent": _count,
            "verdict": (f"задержка удваивается при {degrade} потоках" if degrade
                        else "заметной деградации в пределах лимита не видно")}


def mode_slow_read(ip, tls, host):
    n = min(SLOW_CONN // 2 or 1, 6)
    held, dropped = 0, 0
    socks = []
    try:
        for _ in range(n):
            try:
                s = open_sock(ip, tls, host)
                s.sendall(request_bytes(host))
                socks.append(s)
            except (OSError, ssl.SSLError):
                dropped += 1
        end = time.monotonic() + SLOW_SECS
        while time.monotonic() < end:
            time.sleep(0.5)
            for s in list(socks):
                try:
                    s.settimeout(0.3)
                    s.recv(1)  # читаем по байту — очень медленный клиент
                except socket.timeout:
                    pass
                except OSError:
                    socks.remove(s)
                    dropped += 1
        held = len(socks)
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
    return {"connections": n, "held_open": held, "dropped_by_server": dropped,
            "duration_sec": SLOW_SECS,
            "verdict": ("сервер держит медленное чтение — возможна подверженность slow-read"
                        if held and not dropped else
                        "сервер закрывает медленные соединения — вероятно есть защита")}


def mode_slow_loris(ip, tls, host):
    n = min(SLOW_CONN, 10)
    socks, dropped = [], 0
    try:
        for _ in range(n):
            try:
                s = open_sock(ip, tls, host)
                s.sendall(f"GET /?{int(time.time())} HTTP/1.1\r\nHost: {host}\r\n".encode())
                socks.append(s)
            except (OSError, ssl.SSLError):
                dropped += 1
        end = time.monotonic() + SLOW_SECS
        while time.monotonic() < end:
            time.sleep(DRIBBLE)
            for s in list(socks):
                try:
                    s.sendall(f"X-a{int(time.monotonic())}: b\r\n".encode())  # по одному заголовку, запрос не завершаем
                except OSError:
                    socks.remove(s)
                    dropped += 1
        held = len(socks)
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
    return {"connections": n, "held_open": held, "dropped_by_server": dropped,
            "duration_sec": SLOW_SECS,
            "verdict": ("соединения с неполными заголовками держатся — нет защиты от slowloris "
                        "(поставьте таймаут заголовков / reqtimeout)"
                        if held > n // 2 else
                        "сервер сбрасывает неполные запросы — защита от slowloris есть")}


def mode_keepalive(ip, tls, host):
    reused, timeout_sec = 0, None
    try:
        s = open_sock(ip, tls, host)
        for _ in range(5):  # последовательные запросы в одном соединении
            s.sendall(request_bytes(host, keepalive=True))
            if read_status(s):
                reused += 1
            else:
                break
        for wait in (1, 2, 4):  # примерный idle-таймаут keep-alive
            if wait > SLOW_SECS:
                break
            time.sleep(wait)
            try:
                s.sendall(request_bytes(host, keepalive=True))
                if not read_status(s):
                    timeout_sec = wait
                    break
            except OSError:
                timeout_sec = wait
                break
        s.close()
    except (OSError, ssl.SSLError) as e:
        return {"error": f"keep-alive не проверить: {type(e).__name__}"}
    return {"requests_reused_on_one_connection": reused,
            "idle_timeout_about_sec": timeout_sec if timeout_sec else ">4",
            "verdict": (f"соединение переиспользуется, keep-alive рвётся около {timeout_sec}с"
                        if timeout_sec else
                        "keep-alive держится дольше 4с, соединение переиспользуется")}


MODES = {
    "rate_limit_check": mode_rate_limit,
    "http_load_test": mode_load,
    "burst_spike_test": mode_burst,
    "concurrency_check": mode_concurrency,
    "slow_read_check": mode_slow_read,
    "slow_loris_check": mode_slow_loris,
    "keepalive_check": mode_keepalive,
}


def check(mode, host):
    if mode not in MODES:
        sys.exit(f"неизвестный режим: {mode}")
    host = c.host(host)
    ip = resolve(host)
    tls = scheme(ip, host)
    result = MODES[mode](ip, tls, host)
    result.update({
        "target": host, "resolved_ip": ip, "scheme": "https" if tls else "http", "mode": mode,
        "requests_sent": _count,
        "limits": {"max_requests": MAX_REQUESTS, "max_connections": MAX_CONN,
                   "max_duration_sec": MAX_DURATION, "target_rps": TARGET_RPS},
        "note": "Диагностика с жёсткими лимитами. Тестируйте только свои сервисы или с письменного разрешения.",
    })
    return result


def main(mode, host):
    c.out(check(mode, host))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Использование: python tool.py <mode> <домен или IP>")
    main(sys.argv[1], sys.argv[2])
