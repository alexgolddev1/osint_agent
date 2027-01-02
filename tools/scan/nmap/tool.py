
import ipaddress
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

# каталог инструмента в пути, чтобы modes.py импортировался и при запуске скриптом, и при импорте в тестах
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import client as c
from modes import MODES, COMMON, RISKY


TIMEOUT = 540  # больше, чем host-timeout: при нехватке времени nmap сам отдаёт частичный XML
NO_PN_MODES = {"discovery", "trace"}
OPEN_STATES = {"open", "open|filtered"}


def parse(target, stdout, stderr=""):
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError:
        error = stderr.strip().splitlines()
        sys.exit(
            error[-1][:200] if error
            else "nmap не вернул корректный XML"
        )

    results = []

    for host in root.findall("host"):
        status_element = host.find("status")
        status = (
            status_element.get("state")
            if status_element is not None
            else "unknown"
        )

        addresses = []

        for addr in host.findall("address"):
            addresses.append({
                "address": addr.get("addr"),
                "type": addr.get("addrtype"),
                "vendor": addr.get("vendor")
            })

        ip = next(
            (
                a["address"]
                for a in addresses
                if a["type"] == "ipv4"
            ),
            None
        )

        mac = next(
            (
                a for a in addresses
                if a["type"] == "mac"
            ),
            None
        )

        hostnames = [
            h.get("name")
            for h in host.findall("hostnames/hostname")
            if h.get("name")
        ]

        ports = []
        vulns = []
        host_findings = []

        for p in host.findall("ports/port"):
            state_element = p.find("state")

            if state_element is None:
                continue

            state = state_element.get("state", "unknown")

            if state not in OPEN_STATES:
                continue

            port_id = p.get("portid")
            protocol = p.get("protocol")

            entry = {
                "port": f"{port_id}/{protocol}",
                "state": state,
                "reason": state_element.get("reason")
            }

            service = p.find("service")

            if service is not None:
                service_name = service.get("name")

                entry["service"] = service_name

                version_parts = [
                    service.get("product"),
                    service.get("version"),
                    service.get("extrainfo")
                ]

                version = " ".join(
                    x for x in version_parts if x
                )

                if version:
                    entry["version"] = version

                if service.get("tunnel"):
                    entry["tunnel"] = service.get("tunnel")

                if service.get("hostname"):
                    entry["hostname"] = service.get("hostname")

                if service.get("ostype"):
                    entry["ostype"] = service.get("ostype")

                entry["risky"] = service_name in RISKY
            else:
                entry["risky"] = False

            findings = []

            for script in p.findall("script"):
                script_id = script.get("id")
                output = (script.get("output") or "").strip()

                finding = {
                    "id": script_id,
                    "output": output[:1000]
                }

                findings.append(finding)

                if "VULNERABLE" in output.upper():
                    vulns.append({
                        "port": entry["port"],
                        "script": script_id,
                        "output": output[:500]
                    })

            if findings:
                entry["findings"] = findings

            ports.append(entry)

        # NSE-скрипты, относящиеся ко всему хосту
        for script in host.findall("hostscript/script"):
            raw = script.get("output") or ""

            host_findings.append({
                "id": script.get("id"),
                "output": raw[:1000]
            })

            if "VULNERABLE" in raw.upper():
                vulns.append({
                    "port": None,
                    "script": script.get("id"),
                    "output": raw[:500]  # исходный текст находки, не UPPERCASE
                })

        os_matches = []

        for match in host.findall("os/osmatch")[:3]:
            os_matches.append({
                "name": match.get("name"),
                "accuracy": match.get("accuracy")
            })

        result = {
            "target": target,
            "ip": ip,
            "addresses": addresses,
            "hostnames": hostnames,
            "state": status,
            "ports": ports,
            "os": os_matches,
            "vulns": vulns,
            "host_findings": host_findings
        }

        results.append(result)

    if not results:
        return {
            "target": target,
            "state": "хост не отвечает или недоступен",
            "ports": [],
            "os": [],
            "vulns": [],
            "host_findings": []
        }

    if len(results) == 1:
        return results[0]

    return {
        "target": target,
        "state": "multiple_hosts",
        "hosts": results,
        "total_hosts": len(results)
    }


def resolve(target):
    """Резолвит цель в публичный IPv4 через dns.google, а не через локальный резолвер сервера.
    Иначе домен с внутренней DNS-записью увёл бы скан во внутреннюю сеть. Внутренние адреса отклоняются."""
    try:
        if ipaddress.ip_address(target).is_global:
            return target
        sys.exit(f"{target} — внутренний или зарезервированный адрес, сканирование отклонено")
    except ValueError:
        pass
    answer = c.get(c.url("https://dns.google/resolve", name=target, type="A"), timeout=15).get("Answer") or []
    for a in answer:
        if a.get("type") == 1:
            try:
                if ipaddress.ip_address(a["data"]).is_global:
                    return a["data"]
            except ValueError:
                pass
    sys.exit(f"{target}: публичный IPv4 не найден (локально домен резолвится во внутренний адрес). Сканирование отклонено")


def scan(mode, target):
    if mode not in MODES:
        sys.exit(f"неизвестный режим: {mode}")

    try:
        # Проверяем цель и резолвим в публичный IP (чтобы не уйти во внутреннюю сеть)
        normalized_target = c.host(target)

        if not normalized_target:
            sys.exit("не удалось определить цель сканирования")

        scan_ip = resolve(normalized_target)

        # Формируем команду; -n: nmap не резолвит сам, сканируем уже проверенный публичный IP
        args = [
            "nmap",
            *MODES[mode],
            "-n"
        ]

        # Убираем -Pn для обнаружения устройств и traceroute
        common_args = list(COMMON)

        if mode in NO_PN_MODES:
            common_args = [
                arg for arg in common_args
                if arg != "-Pn"
            ]

        args.extend(common_args)
        args.append(scan_ip)

        out = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=TIMEOUT
        )

    except subprocess.TimeoutExpired:
        sys.exit("превышено время сканирования nmap")

    except FileNotFoundError:
        sys.exit("nmap не установлен в контейнере")

    except PermissionError:
        sys.exit("недостаточно прав для запуска nmap")

    except Exception as e:
        sys.exit(f"ошибка запуска nmap: {str(e)[:200]}")

    # Проверка результата выполнения
    if out.returncode != 0 and not out.stdout.strip():
        error = out.stderr.strip().splitlines()

        sys.exit(
            error[-1][:200]
            if error
            else "ошибка выполнения nmap"
        )

    result = parse(
        normalized_target,
        out.stdout,
        out.stderr
    )

    # Дополнительная диагностическая информация
    if out.stderr.strip():
        result["nmap_warnings"] = out.stderr.strip()[-1000:]

    result["scan_mode"] = mode

    return result


def main(mode, target):
    result = scan(mode, target)
    c.out(result)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(
            "Использование: "
            "python tool.py <mode> <домен или IP>"
        )

    mode = sys.argv[1]

    if mode not in MODES:
        available = ", ".join(sorted(MODES.keys()))

        sys.exit(
            f"Неизвестный режим: {mode}\n"
            f"Доступные режимы: {available}"
        )

    main(mode, sys.argv[2])
