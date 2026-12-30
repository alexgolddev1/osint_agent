"""Сжимает ответы инструментов: у маленькой модели короткий контекст."""

def _entities(data, role):
    names = []
    for e in data.get("entities") or []:
        if role in (e.get("roles") or []):
            card = (e.get("vcardArray") or [None, []])[1]
            name = next((x[3] for x in card if x[0] == "fn" and x[3]), None) or e.get("handle")
            if name and name not in names:
                names.append(name)
    return names

def _events(data):
    return {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}

def rdap(d):
    ev = _events(d)
    return {"domain": d.get("ldhName"), "registrar": _entities(d, "registrar"),
            "registered": ev.get("registration"), "expires": ev.get("expiration"),
            "changed": ev.get("last changed"), "status": d.get("status"),
            "nameservers": [n.get("ldhName") for n in d.get("nameservers") or []]}

def rdap_ip(d):
    return {"range": f"{d.get('startAddress')} - {d.get('endAddress')}", "name": d.get("name"),
            "owner": _entities(d, "registrant"), "country": d.get("country"),
            "abuse": _entities(d, "abuse")}

def shodan_internetdb(d):
    vulns = d.get("vulns") or []
    return {"ip": d.get("ip"), "ports": d.get("ports"), "hostnames": (d.get("hostnames") or [])[:15],
            "tags": d.get("tags"), "vulns_total": len(vulns), "vulns": vulns[:15],
            "note": "vulns определены по версии ПО и не подтверждены"}

COMPACT = {"rdap": rdap, "rdap_ip": rdap_ip, "shodan_internetdb": shodan_internetdb}

def compact(tool, data):
    return COMPACT[tool](data) if tool in COMPACT and isinstance(data, dict) and "error" not in data else data
