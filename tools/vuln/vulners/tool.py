"""Vulners: сводка по CVE и наличие публичных эксплойтов. Включается, когда задан VULNERS_KEY.

Без ключа инструмент отключён (как ipinfo/viewdns). Парсер защитный: структура ответа Vulners
может меняться, поэтому все поля читаются через .get и отсутствие данных не роняет инструмент.
"""
import sys

from common import client as c

API = "https://vulners.com/api/v3/search/id/"
EXPLOIT_TYPES = {"exploitdb", "metasploit", "packetstorm", "zdt", "githubexploit", "saint", "canvas"}


def lookup(cve):
    key = c.key("VULNERS_KEY")
    data = c.get(c.url(API, id=cve, references="true", apiKey=key), timeout=30)
    documents = ((data.get("data") or {}).get("documents")) or {}
    doc = documents.get(cve) or next(iter(documents.values()), {})
    exploits = [d for d in documents.values()
                if d.get("bulletinFamily") == "exploit" or d.get("type") in EXPLOIT_TYPES]
    enchant = (doc.get("enchantments") or {}).get("exploitation") or {}
    return {
        "cve": cve, "source": "Vulners", "title": doc.get("title"),
        "cvss": (doc.get("cvss") or {}).get("score"),
        "description": (doc.get("description") or "")[:500],
        "has_exploit": bool(exploits) or bool(enchant.get("wildExploited") or enchant.get("pocExploited")),
        "exploits": [e.get("id") for e in exploits if e.get("id")][:8],
        "href": doc.get("href"),
        "references": [r for r in (doc.get("references") or []) if isinstance(r, str)][:6],
    }


def main(cve):
    c.out(lookup(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
