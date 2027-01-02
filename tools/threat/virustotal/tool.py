"""Готовые вердикты VirusTotal: tool.py <domain|ip|url|hash> <значение>. Ничего не отправляет на проверку."""
import base64, json, sys, time
from common import client as c

API = "https://www.virustotal.com/api/v3/"
PER_MINUTE, MAX_WAIT = 4, 40

def slot():
    """Общий для всех процессов лимит: не больше 4 запросов за 60 секунд."""
    import fcntl
    c.CACHE.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + MAX_WAIT
    while True:
        with open(c.CACHE / "virustotal.limit", "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            now = time.time()
            used = [t for t in json.loads(f.read() or "[]") if now - t < 61]
            if len(used) < PER_MINUTE:
                f.seek(0)
                f.truncate()
                f.write(json.dumps(used + [now]))
                return
        wait = used[0] + 61 - now
        if now + wait > deadline:
            sys.exit("лимит VirusTotal, 4 запроса в минуту: повторите через минуту")
        time.sleep(wait + 0.1)

def day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else None

def verdict(a):
    stats = a.get("last_analysis_stats") or {}
    bad = [r for r in (a.get("last_analysis_results") or {}).values() if r.get("category") in ("malicious", "suspicious")]
    bad.sort(key=lambda r: r["category"])
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0),
            "flagged_by": [f"{r.get('engine_name')} ({r.get('result') or r['category']})" for r in bad[:10]],
            "checked": day(a.get("last_analysis_date")), "reputation": a.get("reputation")}

def linked(data, name):
    d = ((data.get("relationships") or {}).get(name) or {}).get("data")
    if isinstance(d, dict):  # to-one связь (напр. last_serving_ip_address) возвращает один объект, не список
        d = [d]
    return [x["id"] for x in (d or []) if isinstance(x, dict) and x.get("id")]

def count(data, name):
    """Сколько объектов в связи: meta.count, если есть, иначе длина вернувшейся страницы."""
    rel = (data.get("relationships") or {}).get(name) or {}
    meta = (rel.get("meta") or {}).get("count")
    return meta if meta is not None else len(rel.get("data") or [])

def cert(a):
    c_ = a.get("last_https_certificate") or {}
    if not c_:
        return None
    san = (c_.get("extensions") or {}).get("subject_alternative_name") or []
    out = {"subject": (c_.get("subject") or {}).get("CN"),
           "issuer": (c_.get("issuer") or {}).get("O") or (c_.get("issuer") or {}).get("CN"),
           "valid_until": (c_.get("validity") or {}).get("not_after"), "san": san[:20]}
    return {k: v for k, v in out.items() if v}

def trust(a, data):
    """Поля доверия и бесплатные связи — приходят в том же ответе, без лишних запросов."""
    return {"popularity_ranks": {k: v.get("rank") for k, v in (a.get("popularity_ranks") or {}).items() if v.get("rank")},
            "total_votes": a.get("total_votes") or {},
            "https_certificate": cert(a),
            "communicating_files": count(data, "communicating_files"),
            "referrer_files": count(data, "referrer_files"),
            "historical_ssl_certs": count(data, "historical_ssl_certificates"),
            "historical_whois": count(data, "historical_whois")}

def parse(kind, value, data):
    a = data.get("attributes") or {}
    categories = sorted({str(x) for x in (a.get("categories") or {}).values()})[:6]
    if kind == "domain":
        subs = linked(data, "subdomains")[:40]
        san = (cert(a) or {}).get("san") or []
        subs = list(dict.fromkeys(subs + [h.lower() for h in san if h.endswith("." + value)]))[:60]
        extra = {"categories": categories, "first_seen": day(a.get("first_seen_date")), "tags": a.get("tags"),
                 "past_ips": [i.removesuffix(value) for i in linked(data, "resolutions")][:10],
                 "subdomains": subs, "siblings": linked(data, "siblings")[:15], **trust(a, data)}
    elif kind == "ip":
        extra = {"network_owner": a.get("as_owner"), "asn": a.get("asn"), "country": a.get("country"), "tags": a.get("tags"),
                 "past_domains": [i.removeprefix(value) for i in linked(data, "resolutions")][:10], **trust(a, data)}
    elif kind == "url":
        extra = {"title": a.get("title"), "final_url": a.get("last_final_url"), "redirects": (a.get("redirection_chain") or [])[:5],
                 "categories": categories, "targeted_brand": {k: v for k, v in (a.get("targeted_brand") or {}).items() if v}, "trackers": sorted(a.get("trackers") or {})[:8],
                 "first_seen": day(a.get("first_submission_date")), "response_code": a.get("last_http_response_code"),
                 "serving_ip": (linked(data, "last_serving_ip_address") or [None])[0], "outgoing_links": (a.get("outgoing_links") or [])[:15],
                 "total_votes": a.get("total_votes") or {}}
    else:
        extra = {"name": a.get("meaningful_name"), "names": (a.get("names") or [])[:5], "type": a.get("type_description"),
                 "size": a.get("size"), "sha256": a.get("sha256"), "first_seen": day(a.get("first_submission_date")),
                 "threat": (a.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                 "sandboxes": [f"{n}: {v.get('category')}" for n, v in (a.get("sandbox_verdicts") or {}).items()][:5],
                 "tags": (a.get("tags") or [])[:8], "total_votes": a.get("total_votes") or {},
                 "contacted_domains": linked(data, "contacted_domains")[:15], "contacted_ips": linked(data, "contacted_ips")[:15],
                 "contacted_urls": count(data, "contacted_urls"), "dropped_files": count(data, "dropped_files"),
                 "bundled_files": count(data, "bundled_files"), "execution_parents": count(data, "execution_parents"),
                 "behaviours": count(data, "behaviours")}
    return {**verdict(a), **{k: v for k, v in extra.items() if v not in (None, [], {}, "")}}

ERRORS = {"401": "ключ VirusTotal неверный или не активирован", "403": "ключ VirusTotal не даёт доступа",
          "404": "в базе VirusTotal нет данных (это не значит, что угроз нет)", "429": "исчерпан лимит VirusTotal"}

def main(kind, value):
    value = {"domain": c.domain, "ip": c.ip, "url": c.link, "hash": c.file_hash}[kind](value)
    dom_rels = "resolutions,subdomains,siblings,communicating_files,referrer_files,historical_ssl_certificates,historical_whois"
    ip_rels = "resolutions,communicating_files,referrer_files,historical_ssl_certificates,historical_whois"
    file_rels = "contacted_domains,contacted_ips,contacted_urls,dropped_files,bundled_files,execution_parents,behaviours"
    path = {"domain": f"domains/{value}?relationships={dom_rels}",
            "ip": f"ip_addresses/{value}?relationships={ip_rels}",
            "hash": f"files/{value}?relationships={file_rels}",
            "url": f"urls/{base64.urlsafe_b64encode(value.encode()).decode().strip('=')}?relationships=last_serving_ip_address"}[kind]
    try:
        r = c.get(API + path, {"x-apikey": c.key("VIRUSTOTAL_KEY")}, timeout=15, before=slot)
    except SystemExit as e:
        sys.exit(next((text for code, text in ERRORS.items() if f"HTTPError {code}" in str(e)), str(e)))
    c.out(parse(kind, value, r["data"]))

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("domain", "ip", "url", "hash"):
        sys.exit("Использование: tool.py <domain|ip|url|hash> <значение>")
    main(*sys.argv[1:])
