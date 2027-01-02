MODES = {
    # =========================
    # ОСНОВНОЕ СКАНИРОВАНИЕ
    # =========================

    "ports": [
        "-sT", "-T4", "--top-ports", "1000",
        "-sV", "--version-light",
        "-O", "--osscan-limit"
    ],

    "all_tcp": [
        "-sT", "-T3", "-p-", "-sV", "--version-light"
    ],

    "syn": [
        "-sS", "-T3", "--top-ports", "1000",
        "-sV", "--version-light"
    ],

    "connect": [
        "-sT", "-T3", "--top-ports", "1000",
        "-sV", "--version-light"
    ],

    "udp": [
        "-sU", "-T3", "--top-ports", "100",
        "-sV", "--version-light"
    ],

    # =========================
    # ОБНАРУЖЕНИЕ УСТРОЙСТВ
    # =========================

    "discovery": [
        "-sn", "-T3"
    ],

    "os": [
        "-O", "-T3", "--osscan-limit"
    ],

    "trace": [
        "-sn", "-T3", "--traceroute"
    ],

    # =========================
    # WEB / HTTP
    # =========================

    "web": [
        "-sT", "-T3",
        "-p", "80,443,8000,8080,8443",
        "-sV",
        "--script",
        "http-title,http-headers,http-methods"
    ],

    "http": [
        "-sT", "-T3",
        "-p", "80,8080,8000",
        "-sV",
        "--script",
        "http-title,http-headers,http-methods"
    ],

    "https": [
        "-sT", "-T3",
        "-p", "443,8443",
        "-sV",
        "--script",
        "http-title,ssl-cert"
    ],

    # =========================
    # SSL / TLS
    # =========================

    "ssl": [
        "-sT", "-T3",
        "-p", "443,8443",
        "--script",
        "ssl-cert,ssl-enum-ciphers"
    ],

    # =========================
    # SSH
    # =========================

    "ssh": [
        "-sT", "-T3",
        "-p", "22",
        "-sV",
        "--script", "ssh-hostkey"
    ],

    # =========================
    # SMB / WINDOWS
    # =========================

    "smb": [
        "-sT", "-T3",
        "-p", "139,445",
        "-sV",
        "--script",
        "smb-os-discovery,smb-protocols,smb-security-mode,smb2-security-mode"
    ],

    # =========================
    # DNS
    # =========================

    "dns": [
        "-sU", "-T3",
        "-p", "53",
        "-sV",
        "--script", "dns-nsid,dns-recursion"
    ],

    # =========================
    # FTP
    # =========================

    "ftp": [
        "-sT", "-T3",
        "-p", "21",
        "-sV",
        "--script", "banner"
    ],

    # =========================
    # SMTP
    # =========================

    "smtp": [
        "-sT", "-T3",
        "-p", "25,465,587",
        "-sV",
        "--script", "banner"
    ],

    # =========================
    # SNMP
    # =========================

    "snmp": [
        "-sU", "-T3",
        "-p", "161",
        "-sV",
        "--script", "snmp-info"
    ],

    # =========================
    # NTP
    # =========================

    "ntp": [
        "-sU", "-T3",
        "-p", "123",
        "-sV",
        "--script", "ntp-info"
    ],

    # =========================
    # LDAP
    # =========================

    "ldap": [
        "-sT", "-T3",
        "-p", "389,636",
        "-sV",
        "--script", "ldap-rootdse"
    ],

    # =========================
    # RDP
    # =========================

    "rdp": [
        "-sT", "-T3",
        "-p", "3389",
        "-sV",
        "--script", "rdp-enum-encryption,rdp-ntlm-info"
    ],

    # =========================
    # DATABASES
    # =========================

    "databases": [
        "-sT", "-T3",
        "-p", "1433,1521,3306,5432,6379,9200,27017",
        "-sV", "--version-light"
    ],

    # =========================
    # RPC
    # =========================

    "rpc": [
        "-sT", "-T3",
        "-p", "111",
        "-sV",
        "--script", "rpcinfo"
    ],

    # =========================
    # BANNERS
    # =========================

    "banner": [
        "-sT", "-T3",
        "--top-ports", "1000",
        "-sV",
        "--script", "banner"
    ],

    # =========================
    # SECURITY AUDIT
    # =========================

    # Авто-запускаемый режим разведки: только НЕразрушающий детект. Категории dos/exploit/brute
    # исключены — это и граница «инструмент не эксплуатирует и не кладёт службу», и отсечение самых
    # медленных скриптов (http-slowloris-check и пр.), из-за которых скан упирался в host-timeout.
    "vulns": [
        "-sT", "-T4",
        "--top-ports", "1000",
        "-sV", "--version-light",
        "--script", "vuln and not (dos or exploit or brute)"
    ],

    "safe": [
        "-sT", "-T3",
        "--top-ports", "1000",
        "-sV",
        "--script", "safe"
    ],

    "malware": [
        "-sT", "-T3",
        "--top-ports", "1000",
        "-sV",
        "--script", "malware"
    ],

    "discovery_nse": [
        "-sT", "-T3",
        "--top-ports", "1000",
        "-sV",
        "--script", "discovery"
    ],

    # =========================
    # ПРОФИЛИ БЕЗОПАСНОСТИ (только детект; без dos/brute/exploit)
    # =========================

    "http_vuln": [
        "-sT", "-T3", "-p", "80,443,8080,8443", "-sV",
        "--script", "http-vuln-* and not (dos or exploit or brute)"
    ],

    "http_headers": [
        "-sT", "-T3", "-p", "80,443,8080,8443", "-sV",
        "--script", "http-security-headers,http-headers,http-cookie-flags"
    ],

    "http_methods": [
        "-sT", "-T3", "-p", "80,443,8080,8443",
        "--script", "http-methods"
    ],

    "ssl_vuln": [
        "-sT", "-T3", "-p", "443,8443",
        "--script", "ssl-enum-ciphers,ssl-heartbleed,ssl-poodle,ssl-ccs-injection,ssl-dh-params"
    ],

    "smb_vuln": [
        "-sT", "-T3", "-p", "139,445", "-sV",
        "--script", "smb-vuln-* and not (dos or brute)"
    ],

    "dns_security": [
        "-sT", "-T3", "-p", "53",
        "--script", "dns-recursion,dns-nsid,dns-cache-snoop"
    ],

    "service_vuln": [
        "-sT", "-T3", "--top-ports", "1000", "-sV",
        "--script", "vuln and not (dos or exploit or brute)"
    ],

    "misconfig": [
        "-sT", "-T3", "--top-ports", "1000", "-sV",
        "--script", "default,safe"
    ],

    "backdoor": [
        "-sT", "-T3", "--top-ports", "1000", "-sV",
        "--script", "malware"
    ],

    # vulners: сопоставляет версии служб (-sV) с CVE через API vulners.com (внешний запрос)
    "cve_check": [
        "-sT", "-T3", "--top-ports", "1000", "-sV",
        "--script", "vulners"
    ],
}


# =========================
# ОБЩИЕ ПАРАМЕТРЫ
# =========================

COMMON = [
    "-Pn",
    "--host-timeout", "500s",       # медленные vuln/vulners-сканы отдают частичный результат, а не падают
    "--script-timeout", "120s",     # ни один NSE-скрипт не съедает весь бюджет хоста → скан не отдаёт пусто
    "-oX", "-"
]


# =========================
# ПОТЕНЦИАЛЬНО РИСКОВЫЕ СЕРВИСЫ
# =========================

RISKY = {
    "telnet",
    "ftp",
    "rlogin",
    "rexec",
    "shell",
    "vnc",
    "ms-wbt-server",
    "microsoft-ds",
    "netbios-ssn",
    "smb",
    "mysql",
    "ms-sql-s",
    "postgresql",
    "mongodb",
    "redis",
    "memcached",
    "rpcbind",
    "docker",
    "elasticsearch",
    "ldap",
    "snmp",
    "ftp-data",
    "tftp",
    "ipp",
    "amqp",
    "mqtt",
    "kafka",
    "cassandra",
    "oracle",
    "oracle-tns",
    "nfs",
    "rsync",
    "ajp13",
    "zookeeper",
    "winrm",
    "kerberos-sec",
    "msrpc",
}