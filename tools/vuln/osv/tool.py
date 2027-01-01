"""OSV.dev: уязвимость пакетов/зависимостей по CVE (включает GitHub Security Advisories)."""
import sys

from common import client as c


def lookup(cve):
    data = c.get(f"https://api.osv.dev/v1/vulns/{cve}", timeout=25)
    packages, ecosystems = [], []
    for a in data.get("affected", []):
        p = a.get("package") or {}
        if p.get("name") and p["name"] not in packages:
            packages.append(p["name"])
        if p.get("ecosystem") and p["ecosystem"] not in ecosystems:
            ecosystems.append(p["ecosystem"])
    return {
        "cve": data.get("id", cve), "source": "OSV",
        "aliases": (data.get("aliases") or [])[:8], "related": (data.get("related") or [])[:8],
        "summary": (data.get("summary") or data.get("details") or "")[:500],
        "affected_packages": packages[:12], "ecosystems": ecosystems[:8],
        "severity": [s.get("score") for s in data.get("severity", []) if s.get("score")][:3],
        "references": [r.get("url") for r in data.get("references", []) if r.get("url")][:6],
    }


def main(cve):
    c.out(lookup(c.cve(cve)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python tool.py CVE-XXXX-YYYY")
    main(sys.argv[1])
