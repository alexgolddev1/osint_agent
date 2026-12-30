"""Живая проверка: модель, инструменты и сеть. Код выхода 1, если есть ошибки."""
import json, sys, time
from agent.agent import ask

# вопрос, ожидаемый инструмент, значение из его ответа, которое должно быть в тексте
CASES = [
    ("Кто регистратор example.com?", "rdap", lambda r: r["registrar"][0]),
    ("Когда истекает домен mozilla.org?", "rdap", lambda r: r["expires"][:4]),
    ("Какие почтовые серверы у github.com?", "dns", lambda r: r["MX"][0].split()[-1].rstrip(".")),
    ("Кому принадлежит 8.8.8.8?", "rdap_ip", lambda r: "Google"),
    ("Какие порты открыты на 1.1.1.1?", "shodan_internetdb", lambda r: str(r["ports"][0])),
    ("Найди поддомены python.org", "crtsh", lambda r: ".python.org"),
    ("Сделай полный отчёт по example.com", "domain_report", lambda r: r["rdap"]["registrar"][0]),
    ("Кто регистратор no-such-domain-7f3k9q.com?", "rdap", None),
    ("Проверь домен", None, None),
    ("Чем MX-запись отличается от A-записи?", None, None),
]
ok, start = 0, time.time()
for q, tool, fact in CASES:
    t = time.time()
    try:
        answer, calls = ask(q)
        names = [x[0] for x in calls]
        problem = "" if names == ([tool] if tool else []) else f"вызовы {names}, ожидался {tool}"
        if not problem and fact:
            want = fact(calls[0][2])
            if want.lower() not in answer.lower():
                problem = f"в ответе нет «{want}»"
    except Exception as e:
        answer, calls, problem = "", locals().get("calls", []), f"{type(e).__name__}: {e}"
    ok += not problem
    print(f"{'OK  ' if not problem else 'FAIL'} {time.time()-t:5.1f}s {q} {problem}\n     {answer[:500]}")
    if problem:
        print("     данные:", json.dumps([x[2] for x in calls], ensure_ascii=False)[:500])
print(f"ИТОГ {ok}/{len(CASES)} за {time.time()-start:.0f}s")
sys.exit(ok != len(CASES))
