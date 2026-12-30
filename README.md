# OSINT toolkit

Нужен Docker Desktop.

    copy .env.example .env
    docker compose run --rm --build rdap example.com
    docker compose run --rm --build shodan_internetdb 8.8.8.8
    docker compose run --rm --build viewdns iphistory example.com

api: запрос по API. browser: Chromium сам открывает сайт, вводит цель и читает результат. manual: выводит ссылку, ничего не запрашивает.
Не включены: Iplogger, Canarytokens, временная почта.

| Инструмент | Тип | Ввод | Ключ |
|---|---|---|---|
| rdap | api | domain | - |
| domain_report | api | domain | - |
| rdap_ip | api | ip | - |
| crtsh | api | domain | - |
| dns | api | domain | - |
| shodan_internetdb | api | ip | - |
| ipinfo | api | ip | IPINFO_TOKEN |
| mxtoolbox | api | domain | MXTOOLBOX_KEY |
| completedns | api | domain | COMPLETEDNS_KEY |
| viewdns | api | command value | VIEWDNS_KEY |
| dnslytics | api | type id | DNSLYTICS_KEY |
| ipip | api | ip | - |
| whois_com_cn | browser | domain | - |
| open_page | browser | url | - |
| browser_sites | browser | domain or ip | - |
| zoomeye | manual | query | - |
| fofa | manual | query | - |
| criminalip | manual | query | - |
| domaintools | manual | query | - |
| myip_ms | browser | ip | - |
| aizhan | browser | domain | - |
| redirect_detective | manual | query | - |
| 17ce | manual | query | - |
| whois_com | browser | domain | - |
| aliyun_whois | browser | domain | - |
| whoissoft | manual | query | - |
| whois_22 | manual | query | - |
| dnsstuff | manual | query | - |
| ip_adress | manual | query | - |
| opengps | manual | query | - |
| imfirewall | browser | ip | - |
| cnnic | manual | query | - |
| chacuo_ipblock | manual | query | - |
| chacuo_ips | manual | query | - |
| icp_miit | manual | query | - |
| icp_bugscaner | manual | query | - |
| t1h2ua | manual | query | - |
| pageglimpse | manual | query | - |
| iknowwhatyoudownload | manual | query | - |


## Агент с локальной моделью

Вы пишете один запрос. Модель сама вызывает инструменты, смотрит результаты, идёт дальше по находкам и пишет выводы.

    ./osint "Проверь домен python.org и сделай отчёт"
    ./osint "Кто регистратор example.com?"
    ./osint

Последняя команда открывает диалог. Отчёты сохраняются в `reports/`.

- Разделы «Кратко» и «Выводы» пишет модель, в них возможны ошибки. Разделы «Сигналы», «Данные» и «Что не удалось проверить» формирует код из ответов инструментов.
- Домены и IP в тексте модели сверяются с данными. Незнакомые значения помечаются.
- Модели доступны только инструменты с `ai_allowed: true` и цели из запроса, их поддомены и найденные IP. Сканирование портов ей недоступно.
- `open_page` открывает ссылку из запроса напрямую: владелец сайта увидит IP вашего сервера. Внутренние адреса закрыты.
- Капча и защита от ботов не обходятся. Такой сайт попадает в раздел «Что не удалось проверить». `myip_ms` включает проверку после нескольких запросов.

Нужны сеть Docker `skill-factory` с контейнером `ollama` и модель `qwen3-osint-agent`. Другой сервер и модель задаются через `OLLAMA_URL` и `OLLAMA_MODEL`. Ответы источников кэшируются на сутки (`CACHE_TTL`).

Проверки:

    docker compose -f docker-compose.agent.yml build agent
    docker compose -f docker-compose.agent.yml run --rm --entrypoint python agent -m unittest tests.test_unit
    docker compose -f docker-compose.agent.yml run --rm --entrypoint python agent -m tests.eval_agent
