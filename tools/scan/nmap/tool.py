"""Активное сканирование nmap: tool.py <ports|vulns> <домен или IP>.
Сканируйте только свои системы или с письменного разрешения владельца. Жалобы приходят на IP этого сервера."""
import subprocess, sys, xml.etree.ElementTree as ET
from common import client as c

# фиксированные режимы: модель не собирает флаги сама. Без обхода защиты, подбора паролей и DoS-скриптов.
# -sT (connect) надёжно проходит через NAT контейнера; -O определяет ОС по возможности.
MODES = {
    "ports": ["-sT", "-T4", "--top-ports", "1000", "-sV", "--version-light", "-O", "--osscan-limit"],
    "vulns": ["-sT", "-T4", "--top-ports", "1000", "-sV", "--version-light", "--script", "vuln"],
}
COMMON = ["-Pn", "--host-timeout", "280s", "-oX", "-"]
RISKY = {"telnet", "ftp", "rlogin", "rexec", "shell", "vnc", "ms-wbt-server", "microsoft-ds",
         "netbios-ssn", "smb", "mysql", "ms-sql-s", "postgresql", "mongodb", "redis", "memcached",
         "rpcbind", "docker", "elasticsearch", "ldap", "snmp"}

def parse(target, stdout, stderr=""):
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError:
        sys.exit((stderr.strip().splitlines() or ["nmap не вернул данных"])[-1][:200])
    host = root.find("host")
    if host is None:
        return {"target": target, "state": "хост не отвечает или недоступен", "ports": [], "os": [], "vulns": []}
    addr = host.find("address")
    ports, vulns = [], []
    for p in host.findall("ports/port"):
        state = p.find("state").get("state")
        if "open" not in state:
            continue
        svc = p.find("service")
        entry = {"port": p.get("portid") + "/" + p.get("protocol"), "state": state}
        if svc is not None:
            entry["service"] = svc.get("name")
            version = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
            if version:
                entry["version"] = version
        findings = []
        for s in p.findall("script"):
            out = (s.get("output") or "").strip().replace("\n", " ")
            findings.append(f"{s.get('id')}: {out[:200]}")
            if "VULNERABLE" in (s.get("output") or ""):
                vulns.append(f"{entry['port']} {s.get('id')}")
        if findings:
            entry["findings"] = findings
        entry["risky"] = entry.get("service") in RISKY
        ports.append(entry)
    os = [{"name": m.get("name"), "accuracy": m.get("accuracy")} for m in host.findall("os/osmatch")[:3]]
    return {"target": target, "ip": addr.get("addr") if addr is not None else None,
            "state": host.find("status").get("state"), "ports": ports, "os": os, "vulns": vulns}

def scan(mode, target):
    try:
        out = subprocess.run(["nmap", *MODES[mode], *COMMON, target],
                             capture_output=True, text=True, timeout=265)
    except subprocess.TimeoutExpired:
        sys.exit("превышено время сканирования nmap")
    except FileNotFoundError:
        sys.exit("nmap не установлен в контейнере")
    return parse(target, out.stdout, out.stderr)

def main(mode, target):
    c.out(scan(mode, c.host(target)))

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in MODES:
        sys.exit("Использование: tool.py <ports|vulns> <домен или IP>")
    main(*sys.argv[1:])
