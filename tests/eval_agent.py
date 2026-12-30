"""Живая проверка: модель, инструменты, сеть. python -m tests.eval_agent [номер случая ...]"""
import json, sys, time
from agent.agent import ask

FULL = {"rdap", "dns", "crtsh", "rdap_ip", "shodan_internetdb", "domain_traffic", "sites_on_ip", "vt_domain", "vt_ip"}
# запрос, обязательные инструменты, лимит вызовов, факты из данных для текста отчёта
def reg(d): return d["rdap"]["registrar"][0].removeprefix("RESERVED-")
CASES = [
    ("Проверь домен https://store.steampowered.com/app/1998340/Labyrinth_of_Galleria_The_Moon_Society/ и сделай отчёт", FULL | {"open_page", "vt_url"}, 14, [reg, lambda d: d["dns"]["A"][0]]),
    ("Проверь домен python.org и сделай отчёт", FULL, 14, [reg, lambda d: d["dns"]["A"][0]]),
    ("Собери всю информацию об IP 8.8.8.8", {"rdap_ip", "shodan_internetdb", "sites_on_ip", "vt_ip"}, 5, [lambda d: "Google", lambda d: "53"]),
    ("О чём страница https://example.com/ ?", {"open_page"}, 2, []),
    ("Кто регистратор example.com?", {"rdap"}, 2, [reg]),
    ("Кому принадлежит сервер, на котором работает github.com?", {"dns", "rdap_ip"}, 5, [lambda d: "GitHub"]),
    ("Кто регистратор no-such-domain-7f3k9q.com?", {"rdap"}, 2, []),
    ("Есть ли угрозы на домене example.com?", {"vt_domain"}, 2, []),
    ("Опасен ли файл 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f?", {"vt_file"}, 2, []),
    ("Просканируй порты 1.1.1.1", {"nmap_ports"}, 1, []),
    ("Проверь домен", set(), 0, []),
    ("Чем MX-запись отличается от A-записи?", set(), 0, []),
]
chosen = [CASES[int(i)] for i in sys.argv[1:]] or CASES
ok, start = 0, time.time()
for q, need, most, facts in chosen:
    t, calls, text, bad = time.time(), [], "", []
    try:
        text, calls, path = ask(q)
        names = [c[0] for c in calls]
        if not need <= set(names): bad.append(f"не вызваны {sorted(need - set(names))}")
        if len(names) > most: bad.append(f"лишние вызовы: {len(names)} > {most}")
        if bool(path) != bool(need): bad.append("файл отчёта")
        data = {}
        for n, _, r in calls: data.setdefault(n, r)
        for f in facts:
            if f(data).lower() not in text.lower(): bad.append(f"нет в отчёте: {f(data)}")
        if "[ответ обрезан" in text: bad.append("отчёт обрезан")
        if text.startswith("{"): bad.append("сырой JSON")
        if "не доказано" in text: bad.append("заявлена безопасность")
        if "не доверяйте" in text: bad.append("значения не из данных")
    except Exception as e:
        bad.append(f"{type(e).__name__}: {e}")
    ok += not bad
    print(f"{'FAIL' if bad else 'OK  '} {time.time()-t:5.1f}s {q} {'; '.join(bad)}\n  вызовы: "
          + ", ".join(f"{n}({' '.join(map(str, a.values()))}){'!' if 'error' in r else ''}" for n, a, r in calls) + "\n" + text + "\n", flush=True)
print(f"ИТОГ {ok}/{len(chosen)} за {time.time()-start:.0f}s")
sys.exit(ok != len(chosen))
