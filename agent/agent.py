"""Локальный OSINT-агент: модель в Ollama выбирает инструмент, код его проверяет и запускает."""
import json, os, re, sys, urllib.request
from common import client as c
from common.runner import ROOT, run

URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.getenv("OLLAMA_MODEL", "qwen3-osint-agent")
MAX_STEPS = 5
MAX_RESULT = 7000  # символов на один ответ инструмента

# имя для модели: (описание, тип аргумента, папка инструмента, аргументы перед целью, ключ)
TOOLS = {
    "rdap": ("Регистрация домена: регистратор, дата создания, дата истечения (когда истекает домен), статусы, NS", "domain", "rdap", [], None),
    "dns": ("DNS-записи домена: A, AAAA, MX (почта), NS, TXT, SPF, DMARC", "domain", "dns", [], None),
    "crtsh": ("Поддомены домена из журналов сертификатов", "domain", "crtsh", [], None),
    "rdap_ip": ("Владелец IP-адреса и сети, страна, диапазон", "ip", "rdap_ip", [], None),
    "shodan_internetdb": ("Открытые порты и возможные уязвимости IP из базы Shodan. Пассивно, без сканирования", "ip", "shodan_internetdb", [], None),
    "domain_report": ("Полный отчёт по домену: регистрация, DNS, поддомены, владельцы IP и порты. Только если просят отчёт или всё сразу", "domain", "domain_report", [], None),
    "ipinfo": ("Страна и ASN IP-адреса", "ip", "ipinfo", [], "IPINFO_TOKEN"),
    "ip_history": ("Прошлые IP-адреса домена", "domain", "viewdns", ["iphistory"], "VIEWDNS_KEY"),
}

def manifest(folder):
    text = (ROOT / "tools" / folder / "tool.yaml").read_text(encoding="utf-8")
    return dict(re.findall(r'^(\w+): "?(.*?)"?$', text, re.M))

def enabled():
    return {n: t for n, t in TOOLS.items()
            if manifest(t[2]).get("ai_allowed") == "true" and (not t[4] or os.getenv(t[4]))}

def schemas():
    result = [{"type": "function", "function": {"name": n, "description": t[0], "parameters": {
        "type": "object", "properties": {t[1]: {"type": "string"}}, "required": [t[1]]}}}
        for n, t in enabled().items()]
    result.append({"type": "function", "function": {"name": "suggest_links",
        "description": "Ссылки на сайты для ручной проверки. Только если пользователь просит ссылки или сайты",
        "parameters": {"type": "object", "properties": {}}}})
    return result

def links():
    items = [manifest(p.name) for p in sorted((ROOT / "tools").iterdir()) if (p / "tool.yaml").exists()]
    return {"links": {m["name"]: m["site"] for m in items if m.get("type") == "manual"}}

def targets(text):
    """Домены и IP, которые написал сам пользователь."""
    found = set()
    for word in re.findall(r"[\w.:-]+", text.lower()):
        word = word.strip(".:-")
        for candidate in (word, word.rsplit(":", 1)[0]):
            for check in (c.ip, c.domain):
                try:
                    found.add(check(candidate))
                except SystemExit:
                    pass
    return found

def execute(name, args, allowed):
    """Цель должна быть из запроса пользователя либо IP из DNS: так чужой текст не управляет агентом."""
    if name == "suggest_links":
        return links()
    if name not in enabled():
        return {"error": f"Нет инструмента {name}"}
    _, kind, folder, prefix, _ = TOOLS[name]
    try:
        value = {"domain": c.domain, "ip": c.ip}[kind](str(args.get(kind, "")))
    except SystemExit as e:
        return {"error": str(e)}
    if value not in allowed:
        return {"error": f"Цель {value} не указана пользователем. Запрос отклонён"}
    result = run(folder, *prefix, value)
    if name == "dns":
        for k in ("A", "AAAA"):
            if isinstance(result.get(k), list):
                allowed.update(result[k])
    if name == "domain_report":
        allowed.update(result.get("ips") or {})
    return result

def chat(messages):
    body = {"model": MODEL, "messages": messages, "tools": schemas(), "stream": False}
    req = urllib.request.Request(URL + "/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = json.load(r)
    if data.get("done_reason") == "length":
        data["message"]["content"] = data["message"].get("content", "") + "\n[ответ обрезан по лимиту токенов]"
    return data["message"]

def ask(question, history=(), log=None, chat=chat, execute=execute):
    """Возвращает ответ и список вызовов [(инструмент, аргументы, результат)]."""
    messages = [*history, {"role": "user", "content": question}]
    allowed = targets(" ".join(m["content"] for m in messages if m["role"] == "user"))
    calls = []
    for _ in range(MAX_STEPS):
        msg = chat(messages)
        if not msg.get("tool_calls"):
            return msg.get("content", "").strip(), calls
        messages.append(msg)
        for call in msg["tool_calls"]:
            name, args = call["function"]["name"], call["function"].get("arguments") or {}
            if any(x[:2] == (name, args) for x in calls):
                result = {"error": "Этот вызов уже выполнен, используй полученный результат"}
            else:
                if log:
                    log(f"→ {name} {json.dumps(args, ensure_ascii=False)}")
                result = execute(name, args, allowed)
                calls.append((name, args, result))
            text = json.dumps(result, ensure_ascii=False)
            if len(text) > MAX_RESULT:
                text = text[:MAX_RESULT] + " …[обрезано]"
            messages.append({"role": "tool", "tool_name": name, "content": text})
    return "Достигнут лимит шагов, ответ не готов.", calls

def main():
    log = lambda s: print(s, file=sys.stderr)
    if len(sys.argv) > 1:
        print(ask(" ".join(sys.argv[1:]), log=log)[0])
        return
    history = []
    while True:
        try:
            q = input("\n> ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if q:
            answer, _ = ask(q, history, log)
            print(answer)
            history = [*history, {"role": "user", "content": q}, {"role": "assistant", "content": answer}][-4:]

if __name__ == "__main__":
    main()
