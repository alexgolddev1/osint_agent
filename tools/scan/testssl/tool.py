"""Активный аудит TLS/SSL через testssl.sh.

Цель резолвим в публичный IPv4 (dns.google) и прибиваем соединение к нему через --ip, сохраняя
имя хоста для SNI — чтобы split-horizon DNS сервера не увела аудит во внутреннюю сеть. Парсер
(`parse`) вынесен отдельно и тестируется без бинарника.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from common import client as c

TIMEOUT = 380


def _binary():
    """Имя бинарника зависит от дистрибутива: Debian/Ubuntu ставят `testssl`, upstream — `testssl.sh`."""
    for name in ("testssl", "testssl.sh"):
        if shutil.which(name):
            return name
    return None
MODES = {"vulns": ["-U"], "full": [], "protocols": ["-p"], "certificate": ["-S"]}
SEVERE = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "WARN": 4}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def parse(host, ip, mode, data):
    """Из JSON testssl собирает находки с severity и номера CVE. Формат: плоский список объектов
    {id, severity, finding, cve}. Ключевые поля стабильны между версиями."""
    items = data if isinstance(data, list) else (data.get("scanResult") or data.get("findings") or [])
    findings, cves = [], []
    for item in items:
        if not isinstance(item, dict):
            continue
        sev = (item.get("severity") or "").upper()
        text = str(item.get("finding") or "")
        hits = CVE_RE.findall(str(item.get("cve") or "") + " " + text)
        # CVE берём ТОЛЬКО из реально помеченных находок (LOW+). testssl пишет номер CVE в каждую
        # проверку, в т.ч. с результатом «not vulnerable/OK» — иначе цель, которой уязвимость НЕ
        # подвержена, попала бы в план эксплуатации как подтверждённая находка (ложное срабатывание).
        if sev in SEVERE:
            cves += hits
            findings.append({"id": item.get("id", ""), "severity": sev,
                             "finding": text[:300], "cve": list(dict.fromkeys(h.upper() for h in hits))[:4]})
    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    findings.sort(key=lambda x: ORDER.get(x["severity"], 9))
    return {"target": host, "resolved_ip": ip, "scan_mode": mode,
            "findings": findings[:40], "by_severity": by_severity,
            "cves": list(dict.fromkeys(x.upper() for x in cves))[:12],
            "note": "Активный аудит TLS. Тестируйте только свои системы или с письменного разрешения."}


def audit(mode, target):
    if mode not in MODES:
        sys.exit(f"неизвестный режим: {mode}")
    host = c.host(target)
    ip = c.resolve_public(host)
    binary = _binary()
    if not binary:
        sys.exit("testssl не установлен в контейнере")
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        args = [binary, "--quiet", "--color", "0", "--warnings", "off",
                "--jsonfile", path, "--ip", ip, *MODES[mode], f"{host}:443"]
        try:
            subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            sys.exit("превышено время аудита testssl")
        except FileNotFoundError:
            sys.exit("testssl не установлен в контейнере")
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            sys.exit("testssl не вернул корректный JSON (возможно, цель недоступна по TLS)")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return parse(host, ip, mode, data)


def main(mode, target):
    c.out(audit(mode, c.host(target)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Использование: python tool.py <mode> <домен или IP>")
    main(sys.argv[1], sys.argv[2])
