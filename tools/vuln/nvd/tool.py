"""NVD: официальное описание уязвимости по номеру CVE (описание, CVSS, CWE, ссылки)."""
import sys

from common import client as c

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def lookup(cve):
    data = c.get(c.url(API, cveId=cve), timeout=30)
    items = data.get("vulnerabilities") or []
    if not items:
        sys.exit(f"{cve} не найден в NVD")
    v = items[0]["cve"]
    desc = next((d["value"] for d in v.get("descriptions", []) if d.get("lang") == "en"),
                next((d["value"] for d in v.get("descriptions", [])), ""))
    cvss = severity = vector = None
    metrics = v.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            entry = metrics[key][0]
            d = entry.get("cvssData", {})
            cvss, vector = d.get("baseScore"), d.get("vectorString")
            severity = d.get("baseSeverity") or entry.get("baseSeverity")
            break
    cwe = []
    for w in v.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value", "").startswith("CWE-") and d["value"] not in cwe:
                cwe.append(d["value"])
    return {
        "cve": v.get("id", cve), "source": "NVD",
        "published": (v.get("published") or "")[:10], "status": v.get("vulnStatus"),
        "cvss": cvss, "severity": severity, "vector": vector,
        "cwe": cwe[:5], "description": desc[:700],
        "references": [r["url"] for r in v.get("references", [])][:6],
    }


def main(cve):
    c.out(lookup(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
