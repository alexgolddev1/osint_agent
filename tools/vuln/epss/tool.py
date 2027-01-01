"""FIRST EPSS: вероятность эксплуатации CVE в ближайшие 30 дней."""
import sys

from common import client as c

API = "https://api.first.org/data/v1/epss"


def lookup(cve):
    data = c.get(c.url(API, cve=cve), timeout=25)
    rows = data.get("data") or []
    if not rows:
        return {"cve": cve, "source": "FIRST EPSS", "epss": None, "note": "нет данных EPSS по этому CVE"}
    d = rows[0]
    return {"cve": cve, "source": "FIRST EPSS",
            "epss": float(d["epss"]), "percentile": float(d["percentile"]), "date": d.get("date")}


def main(cve):
    c.out(lookup(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
