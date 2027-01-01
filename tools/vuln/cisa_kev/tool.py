"""CISA KEV: числится ли CVE среди уязвимостей, эксплуатируемых в реальных атаках."""
import sys

from common import client as c

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def check(cve):
    data = c.get(KEV, timeout=40)
    v = next((x for x in data.get("vulnerabilities", []) if x.get("cveID") == cve), None)
    if not v:
        return {"cve": cve, "source": "CISA KEV", "known_exploited": False,
                "catalog_version": data.get("catalogVersion"),
                "note": "в каталоге активно эксплуатируемых уязвимостей не числится"}
    return {
        "cve": cve, "source": "CISA KEV", "known_exploited": True,
        "vendor": v.get("vendorProject"), "product": v.get("product"),
        "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"),
        "due_date": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse"),
        "required_action": (v.get("requiredAction") or "")[:300],
    }


def main(cve):
    c.out(check(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
