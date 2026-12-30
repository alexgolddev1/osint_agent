"""Проверки без сети и модели: python -m unittest tests.test_unit"""
import json, tempfile, threading, unittest, unittest.mock, urllib.error, urllib.request
from pathlib import Path
from agent import agent, registry, server
from common import browser, client as c
from common.compact import compact
from common.runner import ROOT

def call(name, **args):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}

class T(unittest.TestCase):
    def test_input(self):
        self.assertEqual(c.domain("Пример.рф"), "xn--e1afmkfd.xn--p1ai")
        for bad in ("../etc", "a b.com", "-x", "localhost"):
            with self.assertRaises(SystemExit):
                c.domain(bad)

    def test_targets(self):
        t = agent.targets("Проверь https://Example.com/a, 8.8.8.8 и 1.1.1.1:443.")
        self.assertTrue({"example.com", "8.8.8.8", "1.1.1.1"} <= t)

    def test_guard(self):
        self.assertIn("отклонён", agent.execute("rdap_ip", {"ip": "10.0.0.1"}, {"example.com"})["error"])
        self.assertIn("error", agent.execute("portscan", {"domain": "example.com"}, {"example.com"}))
        self.assertIn("error", agent.execute("rdap", {}, set()))

    def test_only_allowed_tools(self):
        names = {s["function"]["name"] for s in agent.schemas()}
        self.assertIn("rdap", names)
        self.assertFalse(names & {"fofa", "whois_com_cn", "viewdns", "portscan"})

    def test_compact(self):
        r = compact("rdap", {"ldhName": "X.COM", "events": [{"eventAction": "expiration", "eventDate": "2030"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Reg"]]]}]})
        self.assertEqual((r["expires"], r["registrar"]), ("2030", ["Reg"]))
        self.assertEqual(compact("rdap", {"error": "x"}), {"error": "x"})

    def test_loop(self):
        ran = []
        def execute(name, args, allowed):
            ran.append(name)
            return {"A": ["1.2.3.4"]} if name == "dns" else {"ok": 1}
        # повтор вызова не выполняется второй раз
        replies = iter([call("rdap", domain="a.com"), call("rdap", domain="a.com"), {"content": "готово"}])
        text, calls, _ = agent.investigate("a.com", chat=lambda m: next(replies), execute=execute, broad=False)
        self.assertEqual((text, len(calls)), ("готово", 1))
        # при полном исследовании код просит проверить пропущенное
        seen = []
        replies = iter([call("dns", domain="a.com"), {"content": "всё"}])
        def chat(m):
            seen.append(m[-1]["content"])
            return next(replies, {"content": "всё"})
        agent.investigate("проверь a.com", chat=chat, execute=execute, broad=True)
        self.assertIn("rdap для a.com", seen[2])
        self.assertIn("shodan_internetdb для 1.2.3.4", seen[2])

    def test_subdomain_guard(self):
        with unittest.mock.patch.object(agent, "run", return_value={}):
            self.assertEqual(agent.execute("dns", {"domain": "www.a.com"}, {"a.com"}), {})
            self.assertIn("error", agent.execute("dns", {"domain": "evil-a.com"}, {"a.com"}))

    def test_report(self):
        calls = [("rdap", {"domain": "a.com"}, {"error": "HTTP | 404"})]
        self.assertIn("ошибка: HTTP / 404", agent.checks(calls))
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.object(agent, "REPORTS", Path(d)):
            self.assertIn("## Проверки", agent.save("a.com ../x", "текст", calls).read_text(encoding="utf-8"))

    def test_facts_and_signals(self):
        calls = [("dns", {"domain": "a.com"}, {"A": ["1.2.3.4"], "MX": ["0 m.a.com."], "TXT": [], "DMARC": ["v=DMARC1; p=none"]}),
                 ("shodan_internetdb", {"ip": "1.2.3.4"}, {"ports": [80, 3389], "vulns_total": 0, "vulns": [], "hostnames": []})]
        s = " ".join(agent.signals(calls))
        for want in ("нет SPF", "p=none", "3389"):
            self.assertIn(want, s)
        self.assertIn("1.2.3.4", agent.facts(calls))

    def test_unknown_values(self):
        self.assertEqual(agent.unknown("Домен a.com, IP 1.2.3.4, 14.08.1995.", "a.com 1.2.3.4"), [])
        self.assertEqual(agent.unknown("Домен a7д.com и 9.9.9.9", "a.com"), ["9.9.9.9", "a7д.com"])
        replies = iter([{"content": "bad.com"}, {"content": "bad.com"}])
        text = agent.write_report("a.com", [("rdap", {"domain": "a.com"}, {"ok": 1})], False, chat=lambda *a, **k: next(replies))
        self.assertIn("не доверяйте: bad.com", text)
        text = agent.write_report("a.com", [("rdap", {"domain": "a.com"}, {"error": "нет записи"})], False, chat=None)
        self.assertIn("rdap a.com: нет записи", text)

    def test_url_target(self):
        q = "Проверь https://store.steampowered.com/app/1998340/Labyrinth_of_Galleria/"
        self.assertEqual(agent.targets(q), {"store.steampowered.com", q.split()[1]})
        with unittest.mock.patch.object(agent, "run", return_value={}):
            self.assertEqual(agent.execute("rdap", {"domain": "steampowered.com"}, agent.targets(q)), {})
            self.assertIn("error", agent.execute("dns", {"domain": "steampowered.com"}, agent.targets(q)))

    def test_no_questions_when_target_given(self):
        seen = []
        replies = iter([{"content": "Что именно проверить?"}, call("rdap", domain="a.com"), {"content": "готово"}])
        def chat(m):
            seen.append(m[-1]["content"])
            return next(replies)
        _, calls, _ = agent.investigate("a.com", chat=chat, execute=lambda *a: {"ok": 1}, broad=False)
        self.assertEqual(len(calls), 1)
        self.assertIn("Не переспрашивай", seen[1])

    def test_open_page_guard(self):
        allowed = agent.targets("Открой https://a.com/x?y=1.")
        self.assertIn("https://a.com/x?y=1", allowed)
        with unittest.mock.patch.object(agent, "run", return_value={}):
            self.assertEqual(agent.execute("open_page", {"url": "https://a.com/other"}, allowed), {})
            for bad in ("https://evil.com/", "file:///etc/passwd", "http://127.0.0.1/", "http://ollama:11434/"):
                self.assertIn("error", agent.execute("open_page", {"url": bad}, allowed))

    def test_private_network_closed(self):
        for host in ("127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "localhost"):
            self.assertFalse(browser.public(host), host)
        self.assertTrue(browser.public("8.8.8.8"))

    def test_site_parsers(self):
        t = ("IP Location: USA\nIP Owner: Google Inc\nWebsites on this IP Now:\n795 are live websites using this IP (8.8.8.8) NOW -\n"
             "a.com (#1) b.net (#2)\nWebsites on this IP Before:\n2,380 live websites used this IP\nc.org (#3)")
        r = browser.myip_ms(t)
        self.assertEqual((r["sites_now"], r["sites_before"], r["examples"]), ("795", "2,380", ["a.com", "b.net"]))
        self.assertEqual(browser.imfirewall("国家:  United States\n省份:  California\n城市:  X")["region"], "California")

    def test_code_completes_investigation(self):
        def execute(name, args, allowed):
            return {"A": ["1.2.3.4"]} if name == "dns" else {"ok": 1}
        _, calls, _ = agent.investigate("проверь a.com", chat=lambda m: {"content": "всё"}, execute=execute, broad=True)
        self.assertEqual({c_[0] for c_ in calls}, {"rdap", "dns", "crtsh", "web_domain", "rdap_ip", "shodan_internetdb", "web_ip"})
        self.assertEqual(agent.missing({"a.com"}, calls), [])

    def test_ip_link(self):
        allowed = agent.targets("Проверь http://45.33.32.156/")
        with unittest.mock.patch.object(agent, "run", return_value={}):
            self.assertEqual(agent.execute("open_page", {"url": "http://45.33.32.156/"}, allowed), {})
        self.assertIn("внутренней сети", browser.redirects("http://127.0.0.1/")[1])

    def test_every_tool_is_used(self):
        folders = {f"{p.parent.name}/{p.name}" for p in (ROOT / "tools").glob("*/*") if (p / "tool.py").exists()}
        self.assertEqual(folders, {t["folder"] for t in registry.TOOLS.values()})

    def test_new_topic(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "social" / "github_user"
            p.mkdir(parents=True)
            (p / "tool.yaml").write_text("functions:\n  - {name: github_user, input: text, description: x}\n", encoding="utf-8")
            tools = registry.load(Path(d))
        self.assertEqual((tools["github_user"]["topic"], tools["github_user"]["folder"]), ("social", "social/github_user"))
        allowed = agent.Allowed()
        allowed.text = "найди пользователя octocat"
        with unittest.mock.patch.dict(registry.TOOLS, tools), unittest.mock.patch.object(agent, "run", return_value={}) as run:
            self.assertEqual(agent.execute("github_user", {"text": "Octocat"}, allowed), {})
            self.assertEqual(run.call_args[0], ("social/github_user", "Octocat"))
            self.assertIn("error", agent.execute("github_user", {"text": "someone"}, allowed))

    def request(self, body, ask):
        s = server.serve(0)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            with unittest.mock.patch.object(agent, "ask", ask):
                r = urllib.request.Request(f"http://127.0.0.1:{s.server_port}/v1/chat/completions", json.dumps(body).encode())
                return urllib.request.urlopen(r, timeout=10).read().decode()
        finally:
            s.shutdown()
            s.server_close()

    def test_api(self):
        def ask(q, history, log):
            log("→ dns a.com")
            return f"отчёт {q} {len(history)}", [1], "reports/x.md"
        messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "раз"}, {"role": "assistant", "content": "два"},
                    {"role": "user", "content": [{"type": "text", "text": "a.com"}]}]
        out = self.request({"messages": messages, "stream": True}, ask)
        self.assertIn("→ dns a.com", out)
        self.assertIn("отчёт a.com 2", out)
        self.assertTrue(out.endswith("data: [DONE]\n\n"))
        self.assertNotIn("reports/", out)
        self.assertIn("отчёт a.com", json.loads(self.request({"messages": messages}, ask))["choices"][0]["message"]["content"])
        with self.assertRaises(urllib.error.HTTPError):
            self.request({"messages": []}, ask)

    def test_api_error_releases_queue(self):
        def ask(*a):
            raise RuntimeError("сбой")
        out = self.request({"messages": [{"role": "user", "content": "x"}], "stream": True}, ask)
        self.assertIn("Ошибка агента", out)
        self.assertFalse(server.BUSY.locked())

if __name__ == "__main__":
    unittest.main()
