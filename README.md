# OSINT-агент

Чат в браузере, похожий на ChatGPT, но с инструментами: локальная модель сама проверяет домен, IP или ссылку и пишет отчёт.

    Браузер → Open WebUI → агент → модель (Ollama) + инструменты

## Запуск

Нужны Docker Compose и видеокарта NVIDIA с nvidia-container-toolkit.

    cp .env.example .env            # заполните BIND_IP и WEBUI_SECRET_KEY
    docker volume create ollama_models
    docker compose up -d --build

Откройте `http://<BIND_IP>:3000`. Первый созданный аккаунт становится администратором, поэтому создайте его сразу.

Из терминала:

    ./osint "Проверь домен python.org и сделай отчёт"
    ./osint

## Инструменты

Лежат в `tools/<тема>/<инструмент>/`. Темы: `web` (сайты и сети), `threat` (угрозы) и `scan` (активное сканирование).

`nmap` активно обращается к цели: запускайте только по своим системам или с письменного разрешения владельца, жалобы придут на IP сервера. Режим задаётся полем `mode` (ports, vulns, ssl, smb, web, ssh…); режимы описаны в [tools/scan/nmap/tool.yaml](tools/scan/nmap/tool.yaml), а флаги nmap для каждого — в [tools/scan/nmap/modes.py](tools/scan/nmap/modes.py). Сканирование не входит в авто-отчёт, агент запускает его лишь по прямой просьбе. Обхода защиты, подбора паролей и DoS-скриптов нет. Режим `cve_check` использует NSE-скрипт `vulners` — он отправляет обнаруженные версии служб во внешний API vulners.com. Режимы `udp`, `syn`, `os`, `snmp`, `dns` за NAT и при фильтрации исходящего часто дают таймаут, поэтому в меню модели их нет (остаются в `modes.py`).

| Функция | Ввод | Что даёт | Ключ |
|---|---|---|---|
| rdap | domain | регистратор, даты | - |
| dns | domain | A, AAAA, MX, NS, TXT, DMARC | - |
| crtsh | domain | поддомены из сертификатов | - |
| rdap_ip | ip | владелец IP и сети | - |
| shodan_internetdb | ip | порты и возможные уязвимости, некоммерческое использование | - |
| domain_traffic | domain | aizhan, whois_com, aliyun_whois через Chromium | - |
| sites_on_ip | ip | myip_ms, imfirewall через Chromium | - |
| open_page | url | редиректы, заголовок и текст страницы | - |
| ipinfo | ip | страна и ASN | IPINFO_TOKEN |
| ip_history | domain | прошлые IP | VIEWDNS_KEY |
| vt_domain | domain | вердикты VirusTotal, категории, история IP, поддомены | VIRUSTOTAL_KEY |
| vt_ip | ip | вердикты, сеть, домены на этом IP | VIRUSTOTAL_KEY |
| vt_url | url | вердикты, редиректы, маскировка под бренд | VIRUSTOTAL_KEY |
| vt_file | hash | вердикты, тип, имена, песочницы | VIRUSTOTAL_KEY |
| nmap | host | активное сканирование, режим в `mode`: ports, vulns, ssl, smb, web и др. | - |

### Как добавить инструмент

1. Создайте папку, например `tools/social/github_user/`. Новая тема это просто новая папка.
2. `tool.py` получает цель аргументом и печатает JSON. При ошибке: `sys.exit("текст")`.

       import sys
       from common import client as c
       c.out(c.get("https://api.github.com/users/" + sys.argv[1]))

3. `tool.yaml` описывает его для модели:

       site: https://api.github.com/
       # key: MY_KEY           инструмент включится, когда ключ задан; добавьте его и в docker-compose.yml
       functions:
         - name: github_user
           input: text         # domain, ip, host (домен или IP), url, hash или text
           # timeout: 300       секунд на запуск, если инструмент долгий
           description: "Профиль пользователя GitHub по логину"
           # full_check: true  запускать при полной проверке такой цели
           # found_ips: 2      для input: ip, проверять столько IP, найденных в DNS

4. `docker compose up -d --build agent`

Модель небольшая: чем короче и точнее описания и чем меньше похожих инструментов, тем лучше она выбирает.

## Важно знать

- Разделы «Кратко» и «Выводы» пишет модель, в них возможны ошибки. «Сигналы», «Данные» и «Что не удалось проверить» формирует код из ответов инструментов.
- Домены и IP в тексте модели сверяются с данными. Незнакомые значения помечаются.
- Модели доступны только цели из запроса, их поддомены и найденные IP. Сканирования портов нет.
- `open_page` открывает ссылку напрямую: владелец сайта увидит IP вашего сервера. Внутренние адреса закрыты.
- VirusTotal: 4 запроса в минуту, 500 в день, только некоммерческое использование. Запрошенные адреса попадают в его общую базу. Ссылки с параметрами отправляются, только если в запросе назван VirusTotal.
- Капча и защита от ботов не обходятся. `myip_ms` включает проверку после нескольких запросов.
- Ответы источников кэшируются на сутки (`CACHE_TTL`). Запросы выполняются по одному.
- Отчёты сохраняются в `reports/`.
- После правки `model/Modelfile` пересоздайте модель: `docker compose exec ollama ollama rm qwen3-osint-agent`, затем `docker compose up -d`.

## Проверки

    docker compose exec agent python -m unittest tests.test_unit
    docker compose exec agent python -m tests.eval_agent
