# OSINT toolkit

Нужен Docker Desktop.

    copy .env.example .env
    docker compose run --rm --build rdap example.com
    docker compose run --rm --build shodan_internetdb 8.8.8.8
    docker compose run --rm --build viewdns iphistory example.com

api: запрос по API. browser: Chromium. manual: выводит ссылку, ничего не запрашивает.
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
| zoomeye | manual | query | - |
| fofa | manual | query | - |
| criminalip | manual | query | - |
| domaintools | manual | query | - |
| myip_ms | manual | query | - |
| aizhan | manual | query | - |
| redirect_detective | manual | query | - |
| 17ce | manual | query | - |
| whois_com | manual | query | - |
| aliyun_whois | manual | query | - |
| whoissoft | manual | query | - |
| whois_22 | manual | query | - |
| dnsstuff | manual | query | - |
| ip_adress | manual | query | - |
| opengps | manual | query | - |
| imfirewall | manual | query | - |
| cnnic | manual | query | - |
| chacuo_ipblock | manual | query | - |
| chacuo_ips | manual | query | - |
| icp_miit | manual | query | - |
| icp_bugscaner | manual | query | - |
| t1h2ua | manual | query | - |
| pageglimpse | manual | query | - |
| iknowwhatyoudownload | manual | query | - |


## Агент с локальной моделью

Модель в Ollama выбирает инструмент, код проверяет цель и запускает его. Модели доступны только инструменты с `ai_allowed: true`. Сканирование портов ей недоступно.

    docker compose -f docker-compose.agent.yml run --rm --build agent "Кто регистратор example.com?"
    docker compose -f docker-compose.agent.yml run --rm agent

Вторая команда открывает диалог. Нужны сеть Docker `skill-factory` с контейнером `ollama` и модель `qwen3-osint-agent`. Другой сервер и модель задаются через `OLLAMA_URL` и `OLLAMA_MODEL`.

Проверки:

    docker compose -f docker-compose.agent.yml run --rm --entrypoint python agent -m unittest tests.test_unit
    docker compose -f docker-compose.agent.yml run --rm --entrypoint python agent -m tests.eval_agent

Данные из ответов проверяйте: маленькая модель может ошибаться. Ответы кэшируются на сутки (`CACHE_TTL`).
