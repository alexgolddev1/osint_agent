"""Vulners: сводка по CVE и наличие публичных эксплойтов. Включается, когда задан VULNERS_KEY.

С октября 2025 Vulners принимает ключ только в заголовке X-Api-Key, а запрос по id — это POST
на /api/v3/search/id с телом {"id": ..., "fields": [...]}. Данные об эксплойтах лежат не в
отдельных документах, а в enchantments.dependencies.references (list из {type, idList}); реальный
CVSS — в metrics.*.cvssNN.baseScore, т.к. нормализованное поле cvss у документа CVELIST пустое.
Парсер защитный и вынесен в parse() для офлайн-тестов.
"""
import sys

from common import client as c

API = "https://vulners.com/api/v3/search/id"
FIELDS = ["id", "type", "title", "description", "href", "cvss", "cvss3", "cvss4",
          "metrics", "epss", "enchantments", "references"]
EXPLOIT_TYPES = {"exploitdb", "metasploit", "packetstorm", "packetstormnews", "zdt", "githubexploit",
                 "saint", "canvas", "nuclei", "seebug", "exploitpack", "d2", "kitploit",
                 "kittysploit", "sploithound", "exploithub"}


def best_cvss(doc):
    """Берём наибольший baseScore среди нормализованных полей и metrics (NVD/CISA-ADP/CNA)."""
    for k in ("cvss4", "cvss3", "cvss"):
        v = (doc.get(k) or {}).get("score")
        if isinstance(v, (int, float)) and v > 0:
            return v
    best = 0.0
    for group in (doc.get("metrics") or {}).values():
        if not isinstance(group, dict):
            continue
        for mv in group.values():
            if isinstance(mv, dict) and isinstance(mv.get("baseScore"), (int, float)):
                best = max(best, mv["baseScore"])
    return best or None


ACTIONABLE_FIRST = ("exploitdb", "metasploit")  # дают готовые команды (searchsploit -x / msfconsole)


def exploit_refs(doc):
    """Из enchantments.dependencies.references собираем эксплойты как 'тип:ID'. Сначала actionable-типы
    (exploitdb/metasploit) — чтобы их не срезал лимит списка в parse() и по ним всегда строились команды."""
    deps = (doc.get("enchantments") or {}).get("dependencies") or {}
    out = []
    for r in deps.get("references") or []:
        if isinstance(r, dict) and r.get("type") in EXPLOIT_TYPES:
            for i in (r.get("idList") or []):
                if i:
                    out.append(f"{r['type']}:{i}")
    out.sort(key=lambda e: ACTIONABLE_FIRST.index(e.split(":", 1)[0]) if e.split(":", 1)[0] in ACTIONABLE_FIRST else len(ACTIONABLE_FIRST))
    return out


def parse(cve, doc):
    ench = doc.get("enchantments") or {}
    epss_list = doc.get("epss") or []
    epss = epss_list[0].get("epss") if epss_list and isinstance(epss_list, list) else None
    exploits = exploit_refs(doc)
    sources = sorted({e.split(":", 1)[0] for e in exploits})
    return {
        "cve": cve, "source": "Vulners",
        "title": doc.get("title"),
        "cvss": best_cvss(doc),
        "ai_score": (ench.get("score") or {}).get("value"),
        "epss": epss,
        "description": (doc.get("description") or "")[:500],
        "has_exploit": bool(exploits),
        "exploit_count": len(exploits),
        "exploit_sources": sources,
        "exploits": exploits[:10],
        "href": doc.get("href"),
    }


def lookup(cve):
    key = c.key("VULNERS_KEY")
    data = c.post(API, {"id": cve, "fields": FIELDS}, headers={"X-Api-Key": key})
    if data.get("result") != "OK":
        sys.exit(f"Vulners вернул ошибку: {str(data.get('data') or data)[:200]}")
    documents = ((data.get("data") or {}).get("documents")) or {}
    doc = documents.get(f"CVELIST:{cve}") or documents.get(cve) or next(iter(documents.values()), {})
    if not doc:
        sys.exit(f"{cve} не найден в Vulners")
    return parse(cve, doc)


def main(cve):
    c.out(lookup(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
