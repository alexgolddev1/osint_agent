"""Проверки без сети и модели: python -m unittest tests.test_unit"""
import importlib.util, json, os, tempfile, time, threading, unittest, unittest.mock, urllib.error, urllib.request
from pathlib import Path
from agent import agent, registry, server
from common import browser, client as c
from common.compact import compact
from common.runner import ROOT

def call(name, **args):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}

class T(unittest.TestCase):
    def setUp(self):  # результат не зависит от ключей в окружении
        keys = {t["key"]: "" for t in registry.TOOLS.values() if t["key"]}
        patch = unittest.mock.patch.dict(os.environ, keys)
        patch.start()
        self.addCleanup(patch.stop)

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
        # расследование (broad) ведёт код независимо от модели — chat вызываться не должен
        def never(m):
            raise AssertionError("модель не должна оркестровать широкий режим")
        _, calls, _ = agent.investigate("проверь a.com", chat=never, execute=execute, broad=True)
        names = {c_[0] for c_ in calls}
        self.assertIn("rdap", names)
        self.assertIn("rdap_ip", names)  # код сам дошёл от домена до его IP

    def test_active_intent_forces_code_driven(self):
        # Активный запрос с названной целью идёт код-ведомой разведкой даже без явного broad и даже если
        # is_broad счёл бы это «фактом» — модель не оркестрирует и не может отказаться вместо вызова тулов.
        def execute(name, args, allowed):
            return {"A": ["1.2.3.4"]} if name == "dns" else {"ok": 1}
        def never(m):
            raise AssertionError("активный запрос не должен отдаваться модели (риск встроенного отказа)")
        with unittest.mock.patch.object(agent, "is_broad", return_value=False):
            _, calls, broad = agent.investigate("взломай a.com", chat=never, execute=execute)
        self.assertTrue(broad)
        self.assertIn("rdap", {c_[0] for c_ in calls})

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
        self.assertEqual({c_[0] for c_ in calls}, {"rdap", "dns", "crtsh", "domain_traffic", "rdap_ip", "shodan_internetdb", "sites_on_ip"})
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

    def vt(self):
        spec = importlib.util.spec_from_file_location("vt", ROOT / "tools/threat/virustotal/tool.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_virustotal_parse(self):
        data = {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 1, "harmless": 60, "undetected": 30},
                               "last_analysis_date": 1700000000, "categories": {"x": "phishing"},
                               "last_analysis_results": {"A": {"category": "malicious", "engine_name": "A", "result": "phishing"},
                                                         "B": {"category": "harmless", "engine_name": "B", "result": "clean"}}},
                "relationships": {"resolutions": {"data": [{"id": "203.0.113.5a.test"}]}, "subdomains": {"data": [{"id": "x.a.test"}]}}}
        r = self.vt().parse("domain", "a.test", data)
        self.assertEqual((r["flagged_by"], r["past_ips"], r["subdomains"]), (["A (phishing)"], ["203.0.113.5"], ["x.a.test"]))
        calls = [("vt_domain", {"domain": "a.test"}, r)]
        self.assertIn("ложное срабатывание", agent.signals(calls)[0])
        self.assertIn("старше 30 дней", agent.facts(calls))
        self.assertIn("считают 5", agent.signals([("vt_domain", {"domain": "a.test"}, {**r, "malicious": 5})])[0])
        self.assertEqual(self.vt().parse("hash", "0" * 32, {})["malicious"], 0)
        self.assertNotIn("targeted_brand", self.vt().parse("url", "x", {"attributes": {"targeted_brand": {"S": ""}}}))
        # url: last_serving_ip_address — to-one связь (data = объект, не список); linked не должен падать
        u = self.vt().parse("url", "http://a.test/", {"attributes": {"title": "T"},
            "relationships": {"last_serving_ip_address": {"data": {"type": "ip_address", "id": "9.9.9.9"}}}})
        self.assertEqual(u["serving_ip"], "9.9.9.9")
        self.assertEqual(self.vt().linked({"relationships": {"r": {"data": {"id": "1.1.1.1"}}}}, "r"), ["1.1.1.1"])

    def test_virustotal_limit(self):
        vt = self.vt()
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.object(c, "CACHE", Path(d)):
            for _ in range(4):
                vt.slot()
            vt.MAX_WAIT = 1
            with self.assertRaises(SystemExit):
                vt.slot()
            (Path(d) / "virustotal.limit").write_text(json.dumps([time.time() - 60.5] * 4))
            vt.slot()

    def test_hash_and_private_links(self):
        h = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        link = "https://a.com/reset?token=1"
        with unittest.mock.patch.dict(os.environ, {"VIRUSTOTAL_KEY": "x"}), unittest.mock.patch.object(agent, "run", return_value={}) as run:
            self.assertEqual(agent.targets("файл " + h.upper()), {h})
            self.assertEqual(agent.missing({h}, []), [("vt_file", h)])
            self.assertEqual(agent.execute("vt_file", {"hash": h}, {h}), {})
            allowed = agent.Allowed(agent.targets(link))
            allowed.text = "проверь " + link
            self.assertIn("личные данные", agent.execute("vt_url", {"url": link}, allowed)["error"])
            self.assertEqual(run.call_count, 1)
            allowed.text += " в virustotal"
            self.assertEqual(agent.execute("vt_url", {"url": link}, allowed), {})

    def test_safe_is_not_claimed(self):
        calls = [("vt_domain", {"domain": "a.com"}, self.vt().parse("domain", "a.com", {}))]
        replies = iter([{"content": "Сайт безопасен"}, {"content": "Угроз не отмечено"}])
        self.assertEqual(agent.write_report("a.com", calls, False, chat=lambda *a, **k: next(replies)), "Угроз не отмечено")
        self.assertIn("не доказано", agent.write_report("a.com", calls, False, chat=lambda *a, **k: {"content": "Он безопасен"}))
        self.assertEqual(agent.unproven("Файл не безопасен", calls), [])

    def nmap(self):
        spec = importlib.util.spec_from_file_location("nm", ROOT / "tools/scan/nmap/tool.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_nmap_parse_and_render(self):
        xml = ('<nmaprun><host><status state="up"/><address addr="45.33.32.156" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="6.6.1p1"/></port>'
               '<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'
               '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd"/>'
               '<script id="http-vuln-x" output="VULNERABLE: something bad"/></port>'
               '<port protocol="tcp" portid="81"><state state="closed"/></port>'
               '</ports>'
               '<hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE: Remote Code Execution MS17-010"/></hostscript>'
               '<os><osmatch name="Linux 3.X" accuracy="95"/></os></host></nmaprun>')
        r = self.nmap().parse("45.33.32.156", xml)
        self.assertEqual([p["port"] for p in r["ports"]], ["22/tcp", "23/tcp", "80/tcp"])  # closed отброшен
        self.assertEqual([x["script"] for x in r["vulns"]], ["http-vuln-x", "smb-vuln-ms17-010"])  # порт + хост-находка
        hv = next(x for x in r["vulns"] if x["script"] == "smb-vuln-ms17-010")
        self.assertIn("Remote Code Execution", hv["output"])  # host-level вывод сохранён в исходном регистре
        self.assertNotIn("REMOTE CODE EXECUTION", hv["output"])
        self.assertTrue(next(p for p in r["ports"] if p["port"] == "23/tcp")["risky"])
        calls = [("nmap", {"host": "45.33.32.156", "mode": "vulns"}, {**r, "scan_mode": "vulns"})]
        s = " ".join(agent.signals(calls))
        self.assertIn("опасные службы", s)
        self.assertIn("http-vuln-x", s)
        f = agent.facts(calls)
        self.assertIn("OpenSSH 6.6.1p1", f)
        self.assertIn("Linux 3.X (95%)", f)
        self.assertIn("VULNERABLE", f)
        self.assertEqual(self.nmap().parse("x", "<nmaprun></nmaprun>")["ports"], [])  # хост не отвечает

    def test_nmap_modes_safety(self):
        import importlib.util as iu
        spec = iu.spec_from_file_location("nmmodes", ROOT / "tools/scan/nmap/modes.py")
        m = iu.module_from_spec(spec); spec.loader.exec_module(m)
        # Авто-запускаемый vulns — только НЕразрушающий детект: dos/exploit/brute исключены
        vulns_scripts = m.MODES["vulns"][m.MODES["vulns"].index("--script") + 1]
        self.assertIn("not (dos or exploit or brute)", vulns_scripts)
        self.assertNotEqual(vulns_scripts.strip(), "vuln")
        # per-script таймаут задан во всех запусках → один скрипт не съедает весь бюджет
        self.assertIn("--script-timeout", m.COMMON)
        # каждый режим из tool.yaml существует в modes.py (нет «неизвестный режим»)
        import re as _re
        yaml = (ROOT / "tools/scan/nmap/tool.yaml").read_text(encoding="utf-8")
        for name in _re.findall(r"\{name:\s*(\w+),", yaml):
            self.assertIn(name, m.MODES, f"режим {name} из yaml отсутствует в modes.py")

    def test_nmap_one_tool_mode_and_guard(self):
        self.assertEqual([n for n in registry.enabled() if n.startswith("nmap")], ["nmap"])  # один инструмент, не 23
        sch = next(s["function"] for s in agent.schemas() if s["function"]["name"] == "nmap")
        self.assertIn("ports", sch["parameters"]["properties"]["mode"]["enum"])
        with unittest.mock.patch.object(agent, "run", return_value={}) as run:
            allowed = agent.Allowed(agent.targets("просканируй порты scanme.nmap.org на уязвимости"))
            self.assertEqual(agent.execute("nmap", {"host": "scanme.nmap.org", "mode": "vulns"}, allowed), {})
            self.assertEqual(run.call_args.args, ("scan/nmap", "vulns", "scanme.nmap.org"))  # режим прокинут
            self.assertEqual(run.call_args.kwargs["timeout"], 560)
            agent.execute("nmap", {"host": "scanme.nmap.org", "mode": "выдумка"}, allowed)
            self.assertEqual(run.call_args.args[1], "ports")  # неизвестный режим → по умолчанию
            self.assertIn("error", agent.execute("nmap", {"host": "8.8.8.8", "mode": "ports"}, allowed))
        self.assertFalse([x for x in agent.missing({"a.com"}, []) if x[0] == "nmap"])  # активное сканирование не авто

    def test_private_targets_refused(self):
        nm = self.nmap()
        self.assertEqual(nm.resolve("8.8.8.8"), "8.8.8.8")  # глобальный литерал — как есть
        with self.assertRaises(SystemExit):
            nm.resolve("192.168.88.71")  # внутренний адрес отклонён
        allowed = agent.Allowed({"192.168.88.71"})  # даже если как-то попал в allowed
        with unittest.mock.patch.object(agent, "run", return_value={}):
            self.assertIn("внутрен", agent.execute("nmap", {"host": "192.168.88.71", "mode": "ports"}, allowed)["error"])
            self.assertIn("внутрен", agent.execute("rdap_ip", {"ip": "192.168.88.71"}, allowed)["error"])

    def test_facts_dedup(self):
        calls = [
            ("rdap", {"domain": "a.com"}, {"registrar": ["R"], "registered": "2025", "expires": "2029", "domain": "a.com"}),
            ("crtsh", {"domain": "a.com"}, {"total": 2, "source": "crt.sh", "names": ["x.a.com"]}),
            ("domain_traffic", {"domain": "a.com"}, {"aliyun_whois": {"registrar": "R", "dnssec": "unsigned"},
                                                     "aizhan": {"title": "T", "server": "nginx"}}),
            ("vt_domain", {"domain": "a.com"}, {**self.vt_blank(), "subdomains": ["x.a.com"],
                                                "past_ips": ["1.2.3.4"], "past_domains": ["36.167junk.a.com", "real.a.com"]}),
        ]
        f = agent.facts(calls)
        self.assertIn("a.com, регистрация:", f)  # регистратор от rdap
        self.assertNotIn("registrar: R", f)  # дубль регистратора из aliyun убран
        self.assertIn("server: nginx", f)  # уникальное из aizhan осталось
        self.assertIn("crt.sh + VirusTotal", f)  # объединённый список поддоменов
        self.assertEqual(f.count("x.a.com"), 1)  # дубль между crt.sh и VT схлопнут
        self.assertNotIn("IP по истории DNS", f)  # past_ips не печатаем
        self.assertNotIn("36.167junk", f)  # мусорный фрагмент отсечён
        self.assertIn("real.a.com", f)  # нормальный домен остался

    def vt_blank(self):
        return {"malicious": 0, "suspicious": 0, "harmless": 1, "undetected": 1, "checked": "2026-12-01"}

    def test_recon_autonomy(self):
        self.assertTrue(agent.wants_active("просканируй порты a.com"))
        self.assertTrue(agent.wants_active("проверь a.com на уязвимости"))
        self.assertTrue(agent.wants_active("Взломай a.com"))      # намерение атаки включает активный режим
        self.assertTrue(agent.wants_active("вломай demo.testfire.net"))  # опечатка без «з» — тоже активный режим
        self.assertTrue(agent.wants_active("атакуй a.com"))
        self.assertTrue(agent.wants_active("получи список эксплойтов на http://a.com/"))   # через «э»
        self.assertTrue(agent.wants_active("список експлойтов на сайт http://a.com/"))     # через «е» (раскладка пользователя)
        self.assertTrue(agent.wants_active("эксплуатация уязвимостей a.com"))
        self.assertFalse(agent.wants_active("сделай отчёт по a.com"))
        # URL и домен одной цели — одно и то же для области/авторизации (URL не гасит план)
        self.assertEqual(agent.scope_host("http://demo.testfire.net/"), "demo.testfire.net")
        self.assertTrue(agent.in_scope("http://demo.testfire.net/", {"demo.testfire.net"}))
        self.assertTrue(agent.in_scope("https://x.demo.testfire.net/p", {"demo.testfire.net"}))
        self.assertEqual(agent.unauthorized({"http://demo.testfire.net/", "demo.testfire.net"}, {"demo.testfire.net"}), [])
        self.assertEqual(agent.unauthorized({"http://evil.com/"}, {"demo.testfire.net"}), ["evil.com"])
        seen = []
        def fake(name, args, allowed):
            v = next(iter(args.values()))
            seen.append((name, v, args.get("mode")))
            return {"A": ["5.6.7.8"]} if name == "dns" else {"ok": 1}

        # Активный режим: СТРОГО названные цели, без авто-пивота на обнаруженные поддомены.
        seed = lambda: [
            ("crtsh", {"domain": "a.com"}, {"names": ["a.com", "x.a.com", "y.a.com", "*.a.com"], "total": 4, "source": "crt.sh"}),
            ("dns", {"domain": "a.com"}, {"A": ["1.2.3.4"]}),
        ]
        agent.recon({"a.com"}, seed(), agent.Allowed({"a.com"}), active=True, execute=fake)
        self.assertFalse([s for s in seen if s[1] in ("x.a.com", "y.a.com")])  # на поддомены НЕ ходим
        self.assertFalse([s for s in seen if s[0] == "open_page"])             # и страницы их не открываем
        self.assertFalse([s for s in seen if s[1] == "5.6.7.8"])               # IP поддомена не появляется
        self.assertIn(("nmap", "1.2.3.4", "ports"), seen)                      # скан только по IP названной цели
        self.assertIn(("nmap", "1.2.3.4", "vulns"), seen)
        self.assertIn(("http_fingerprint", "a.com", None), seen)               # веб-фингерпринт — только названной цели
        self.assertIn(("whatweb", "a.com", None), seen)
        self.assertIn(("tls_audit", "a.com", None), seen)
        self.assertIn(("sqli_audit", "https://a.com/", "sqli_scan"), seen)  # неразрушающий аудит приложения — в авто-режиме
        self.assertFalse([s for s in seen if s[0] == "resilience_check"])   # нагрузочный — НЕ в авто-режиме

        # Пассивное исследование: поддомены раскапываются (read-only), активных инструментов нет.
        seen.clear()
        agent.recon({"a.com"}, seed(), agent.Allowed({"a.com"}), active=False, execute=fake)
        self.assertIn(("dns", "x.a.com", None), seen)                          # пивот на поддомены
        self.assertIn(("dns", "y.a.com", None), seen)
        self.assertIn(("open_page", "https://x.a.com/", None), seen)
        self.assertNotIn("*.a.com", [v for _, v, _ in seen])                   # wildcard пропущен
        self.assertIn(("rdap_ip", "5.6.7.8", None), seen)                      # IP поддомена проверен (пассивно)
        self.assertFalse([s for s in seen if s[0] == "nmap"])                  # без намерения — никакого активного скана
        self.assertFalse([s for s in seen if s[0] in ("http_fingerprint", "whatweb", "tls_audit")])

    def test_exploit_playbook_and_authorization_gate(self):
        calls = [
            ("cve_lookup", {"cve": "CVE-2021-44228"}, {"cvss": 10.0, "severity": "CRITICAL", "cwe": ["CWE-917"], "description": "Apache Log4j2 JNDI RCE"}),
            ("cve_exploited", {"cve": "CVE-2021-44228"}, {"known_exploited": True, "ransomware": "Known"}),
            ("cve_vulners", {"cve": "CVE-2021-44228"}, {"has_exploit": True, "exploits": ["metasploit:MSF:EXPLOIT-X", "exploitdb:EDB-ID:50590", "githubexploit:ABC-123", "kitploit:KITPLOIT:999"]}),
            ("cve_osv", {"cve": "CVE-2021-44228"}, {"affected_packages": ["org.apache.logging.log4j:log4j-core"], "ecosystems": ["Maven"], "summary": "Log4Shell"}),
            ("tls_audit", {"host": "a.com"}, {"findings": [{"id": "ROBOT", "severity": "HIGH", "finding": "vulnerable"}]}),
            ("sqli_audit", {"url": "https://a.com/"}, {"verdict": "вероятна SQL-инъекция", "findings": [
                {"param": "email", "test": "error_based", "dbms": "MySQL", "confidence": "высокая",
                 "evidence": "SQL syntax error", "form": "POST /register"}]}),
            # веб-находки nmap БЕЗ слова VULNERABLE в выводе — раньше терялись (не доходили до плана)
            ("nmap", {"host": "1.2.3.4"}, {"hosts": [{"ip": "1.2.3.4", "vulns": [], "host_findings": [], "ports": [
                {"port": "80/tcp", "findings": [
                    {"id": "http-sql-injection", "output": "Possible sqli for queries: /search.php?q="},
                    {"id": "http-csrf", "output": "Found the following possible CSRF vulnerabilities"}]}]}]}),
        ]
        pb = agent.exploit_playbook(calls)
        self.assertIn("CVE-2021-44228", pb)
        self.assertIn("## SQL-инъекция на a.com", pb)               # SQLi — ОТДЕЛЬНАЯ секция
        self.assertIn("POST /register", pb)                         # находка формы в секции SQLi
        self.assertIn('sqlmap -u "https://a.com/" --forms', pb)     # готовая команда, форму ищет сам sqlmap
        self.assertLess(pb.index("## SQL-инъекция"), pb.index("## План"))  # идёт до общего плана
        # сетевая NSE-находка http-sql-injection остаётся в ПЛАНЕ (сеть), а не в секции SQLi
        self.assertLess(pb.index("Сеть: http-sql-injection"), len(pb))
        self.assertGreater(pb.index("Сеть: http-sql-injection"), pb.index("## План"))
        self.assertIn("Сеть: http-sql-injection", pb)               # NSE-находка без VULNERABLE дошла до плана
        self.assertIn("Сеть: http-csrf", pb)
        self.assertIn("```bash", pb)                    # готовый блок команд
        self.assertIn("searchsploit CVE-2021-44228", pb)
        self.assertIn("nuclei -id CVE-2021-44228 -u https://a.com", pb)  # цель подставлена
        self.assertIn("https://www.exploit-db.com/exploits/50590", pb)   # прямая ссылка на ExploitDB
        self.assertIn("https://vulners.com/githubexploit/ABC-123", pb)   # github-PoC → прямой документ Vulners
        self.assertIn("https://vulners.com/kitploit/KITPLOIT:999", pb)   # kitploit → прямой документ Vulners
        self.assertIn("https://vulners.com/cve/CVE-2021-44228", pb)      # сводная страница всех эксплойтов CVE
        # msfconsole выдаётся для ЛЮБОЙ CVE, даже без metasploit/exploitdb-эксплойта
        self.assertIn('msfconsole -q -x "search cve:2015-0001', "\n".join(agent._cve_commands("CVE-2015-0001", "x.com", ["githubexploit:Z"])))
        self.assertIn("Что это: Apache Log4j2 JNDI RCE", pb)  # краткое описание CVE
        self.assertIn("Где/компонент: org.apache.logging.log4j:log4j-core", pb)  # затронутый компонент из OSV
        self.assertIn("msfconsole -q -x", pb)           # публичный эксплойт → команда поиска модуля
        self.assertIn("testssl --severity HIGH a.com", pb)  # TLS-находка → команда
        self.assertIn("ROBOT", pb)
        self.assertIn("Починка", pb)                    # у каждой записи есть remediation
        self.assertIn("Воздействие: CWE-917", pb)       # CWE без двойного префикса
        self.assertNotIn("CWE CWE-917", pb)
        # Запасная подстановка цели: нет веб/nmap-вызовов → берём домен из rdap, а не заглушку <цель>
        fb = agent.exploit_playbook([
            ("rdap", {"domain": "demo.testfire.net"}, {"registrar": ["x"]}),
            ("cve_lookup", {"cve": "CVE-2007-6750"}, {"cvss": 5.0, "severity": "MEDIUM", "cwe": ["CWE-399"], "description": "Slowloris DoS"}),
        ])
        self.assertIn("nuclei -id CVE-2007-6750 -u https://demo.testfire.net", fb)
        self.assertNotIn("<цель>", fb)
        self.assertIn("Воздействие: CWE-399", fb)
        self.assertNotIn("CWE CWE-399", fb)
        # сетевые и TLS-находки получают пояснение «Что это» + «При атаке»
        expl = agent.exploit_playbook([
            ("nmap", {"host": "1.2.3.4"}, {"hosts": [{"ip": "1.2.3.4", "vulns": [
                {"port": "80/tcp", "script": "http-slowloris-check", "output": "VULNERABLE: Slowloris DOS"}]}]}),
            ("tls_audit", {"host": "a.com"}, {"findings": [
                {"id": "LOGJAM-common_primes", "severity": "HIGH", "finding": "Oakley Group 2"}]}),
        ])
        self.assertIn("Что это: Slowloris", expl)
        self.assertIn("отказ в обслуживании", expl)          # что будет при атаке (сеть)
        self.assertIn("расшифров", expl)                     # что будет при атаке (TLS/LOGJAM)
        self.assertIn("nmap --script http-slowloris-check -p 80 1.2.3.4", expl)
        ru = agent.exploit_playbook(calls, translate=lambda t: "РУ: " + t)  # перевод описания
        self.assertIn("Что это: РУ: Apache Log4j2 JNDI RCE", ru)
        fake = lambda messages, **k: {"content": "## Кратко\nтест\n## Выводы\n- тест"}
        q = "взломай a.com"
        nodb = unittest.mock.patch.object(agent, "AUTH_DB", Path(tempfile.mkdtemp()) / "none.txt")
        with nodb, unittest.mock.patch.dict(os.environ, {"AUTHORIZED_TARGETS": ""}, clear=False):
            blocked = agent.write_report(q, calls, broad=True, chat=fake)
        self.assertIn("План эксплуатации — не выдан", blocked)   # гейт: без авторизации раздел закрыт
        self.assertNotIn("```bash", blocked)                     # никаких команд в закрытом варианте
        with nodb, unittest.mock.patch.dict(os.environ, {"AUTHORIZED_TARGETS": "a.com"}, clear=False):
            allowed = agent.write_report(q, calls, broad=True, chat=fake)
        self.assertIn("План проверки и эксплуатации", allowed)   # авторизовано — раздел выдан
        self.assertIn("msfconsole -q -x", allowed)
        self.assertIn("## Журнал инструментов", allowed)          # «взломай» → полные логи запусков
        self.assertIn("| Инструмент | Цель | Результат |", allowed)
        # без активного намерения раздел не появляется даже при авторизации
        with nodb, unittest.mock.patch.dict(os.environ, {"AUTHORIZED_TARGETS": "a.com"}, clear=False):
            passive = agent.write_report("сделай отчёт по a.com", calls, broad=True, chat=fake)
        self.assertNotIn("План проверки и эксплуатации", passive)
        self.assertNotIn("## Журнал инструментов", passive)       # в пассивном отчёте логи не дублируем

    def test_active_consent_gate(self):
        with unittest.mock.patch.dict(os.environ, {"AUTHORIZED_TARGETS": ""}, clear=False), \
             unittest.mock.patch.object(agent, "AUTH_DB", Path(tempfile.mkdtemp()) / "auth.txt"):
            ran = []
            with unittest.mock.patch.object(agent, "investigate",
                    lambda q, h=(), log=None, **k: (ran.append(q) or ("", [("nmap", {"host": "1.1.1.1"}, {"ok": 1})], True))), \
                 unittest.mock.patch.object(agent, "write_report", lambda q, c, b, **k: "ОТЧЁТ"), \
                 unittest.mock.patch.object(agent, "save", lambda *a, **k: None):
                # Шаг 1: активный запрос по неподтверждённой цели → спрашивает согласие, ничего не запускает.
                text, calls, _ = agent.ask("Взломай testphp.vulnweb.com", history=[])
                self.assertIn(agent.CONSENT_SENTINEL, text)
                self.assertEqual(calls, [])
                self.assertEqual(ran, [])
                self.assertFalse(agent.in_scope("testphp.vulnweb.com", agent.authorized_scope()))
                # Шаг 2: «да» с историей нашего вопроса → заносит в базу и ведёт ИСХОДНУЮ задачу.
                hist = [{"role": "user", "content": "Взломай testphp.vulnweb.com"}, {"role": "assistant", "content": text}]
                _, calls2, _ = agent.ask("да", history=hist)
                self.assertTrue(calls2)                                              # работа пошла
                self.assertEqual(ran, ["Взломай testphp.vulnweb.com"])               # именно исходная цель
                self.assertIn("testphp.vulnweb.com", agent.authorized_scope())       # записано в локальную базу
                self.assertIn("testphp.vulnweb.com", agent.AUTH_DB.read_text(encoding="utf-8"))
                # «да» без нашего запроса в истории — НЕ авторизует и не трактуется как цель.
                ran.clear()
                agent.ask("да", history=[])
                self.assertEqual(ran, ["да"])
                # Пассивный запрос гейт не трогает.
                ran.clear()
                agent.ask("сделай отчёт по example.org", history=[])
                self.assertEqual(ran, ["сделай отчёт по example.org"])
                # Повторный активный запрос по уже подтверждённой цели идёт без переспроса.
                ran.clear()
                _, calls3, _ = agent.ask("просканируй testphp.vulnweb.com на уязвимости", history=[])
                self.assertTrue(calls3)
                self.assertEqual(ran, ["просканируй testphp.vulnweb.com на уязвимости"])

    def test_facts_groups_subdomains(self):
        calls = [
            ("dns", {"domain": "a.com"}, {"A": ["1.2.3.4"], "MX": ["0 m."], "NS": ["ns.a.com"]}),
            ("dns", {"domain": "x.a.com"}, {"A": ["9.9.9.9"]}),
            ("dns", {"domain": "y.a.com"}, {"A": ["9.9.9.9"]}),
        ]
        f = agent.facts(calls)
        self.assertIn("a.com, DNS:", f)  # основной домен — подробно
        self.assertIn("Поддомены (2) → 9.9.9.9:", f)  # одинаковые пивоты схлопнуты в одну строку

    def test_virustotal_extra_fields(self):
        data = {"attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 40},
            "popularity_ranks": {"Cisco Umbrella": {"rank": 1234}},
            "total_votes": {"harmless": 3, "malicious": 1},
            "last_https_certificate": {"subject": {"CN": "a.test"}, "issuer": {"O": "Let's Encrypt"},
                                       "validity": {"not_after": "2027-01-01"},
                                       "extensions": {"subject_alternative_name": ["a.test", "vpn.a.test"]}}},
            "relationships": {
                "subdomains": {"data": [{"id": "x.a.test"}]},
                "siblings": {"data": [{"id": "b.test"}]},
                "communicating_files": {"meta": {"count": 7}, "data": [{"id": "abc"}]},
                "referrer_files": {"data": [{"id": "d1"}, {"id": "d2"}]},
                "historical_ssl_certificates": {"meta": {"count": 12}},
                "historical_whois": {"meta": {"count": 3}}}}
        r = self.vt().parse("domain", "a.test", data)
        self.assertEqual((r["communicating_files"], r["referrer_files"], r["historical_ssl_certs"]), (7, 2, 12))
        self.assertEqual(r["siblings"], ["b.test"])
        self.assertEqual(r["https_certificate"]["issuer"], "Let's Encrypt")
        self.assertIn("vpn.a.test", r["subdomains"])  # SAN-имя из сертификата попало в поддомены
        self.assertEqual(r["popularity_ranks"], {"Cisco Umbrella": 1234})
        calls = [("vt_domain", {"domain": "a.test"}, r)]
        f = agent.facts(calls)
        self.assertIn("общается malware-файлов: 7", f)
        self.assertIn("TLS-сертификат: Let's Encrypt", f)
        self.assertIn("рейтинги:", f)
        self.assertIn("голоса сообщества: за 3, против 1", f)
        self.assertIn("7 файлов", " ".join(agent.signals(calls)))

    def test_virustotal_file_iocs(self):
        data = {"attributes": {"last_analysis_stats": {"malicious": 50, "suspicious": 0, "harmless": 0, "undetected": 10},
                               "meaningful_name": "x.exe", "type_description": "PE32"},
                "relationships": {"contacted_domains": {"data": [{"id": "evil.test"}]},
                                  "contacted_ips": {"data": [{"id": "9.9.9.9"}]},
                                  "dropped_files": {"meta": {"count": 4}}, "behaviours": {"meta": {"count": 2}}}}
        r = self.vt().parse("hash", "0" * 64, data)
        self.assertEqual((r["contacted_domains"], r["contacted_ips"], r["dropped_files"], r["behaviours"]),
                         (["evil.test"], ["9.9.9.9"], 4, 2))
        f = agent.facts([("vt_file", {"hash": "0" * 64}, r)])
        self.assertIn("обращается к доменам: evil.test", f)
        self.assertIn("бросает файлов: 4", f)

    def test_nmap_modes_consistent(self):
        import yaml
        spec = yaml.safe_load((ROOT / "tools/scan/nmap/tool.yaml").read_text(encoding="utf-8"))
        declared = [m["name"] for m in spec["functions"][0]["modes"]]
        self.assertIn("ports", declared)
        self.assertEqual(set(declared) - set(self.nmap().MODES), set())  # каждый режим меню определён в modes.py

    def load(self, folder):  # загрузить tool.py инструмента отдельным модулем (как nmap выше)
        spec = importlib.util.spec_from_file_location(folder.replace("/", "_"), ROOT / "tools" / folder / "tool.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_sqli_detect_and_guard(self):
        m = self.load("stres_test/sqli_tool")
        with self.assertRaises(SystemExit):  # внутренний адрес не проверяем
            m.resolve("10.0.0.1")
        self.assertEqual(m.db_error("You have an error in your SQL syntax; MariaDB server", "")[0], "MySQL")
        self.assertIsNone(m.db_error("SQL syntax error", "SQL syntax error")[0])  # та же ошибка в базовом ответе — не признак
        m.resolve = lambda host: "93.184.216.34"  # не ходим в сеть

        def fake(ip, tls, host, path, port=None, **kw):
            import urllib.parse
            body = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL"
                    if "'" in urllib.parse.unquote(path) else "обычная страница")
            return {"status": 200, "len": len(body), "text": body, "elapsed": 0.1, "server": "nginx"}

        m.fetch = fake
        r = m.audit("sqli_error_based", "http://site.test/item?id=1")
        self.assertEqual(r["resolved_ip"], "93.184.216.34")
        self.assertTrue(any(f["test"] == "error_based" and f["dbms"] == "MySQL" for f in r["findings"]))
        self.assertEqual(r["verdict"], "вероятна SQL-инъекция")
        clean = self.load("stres_test/sqli_tool")  # без признаков → ничего не найдено
        clean.resolve = lambda host: "93.184.216.34"
        clean.fetch = lambda *a, **k: {"status": 200, "len": 2, "text": "ok", "elapsed": 0.1, "server": "x"}
        self.assertEqual(clean.audit("sqli_headers_check", "http://site.test/")["verdict"], "признаков SQL-инъекции не найдено")

        # разбор HTML-форм: скрытое поле и submit сохраняются, action/method читаются
        forms = m.find_forms('<form action="/register" method="POST">'
                             '<input name="email" type="email">'
                             '<input type="hidden" name="nonce" value="abc">'
                             '<input type="submit" name="go" value="ok"></form>')
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "post")
        self.assertEqual([n for n, _, _ in forms[0]["fields"]], ["email", "nonce", "go"])

        # error-based SQLi в POST-поле формы (например форма регистрации)
        fm = self.load("stres_test/sqli_tool")
        fm.resolve = lambda host: "93.184.216.34"
        page = ('<html><form action="/register" method="post">'
                '<input name="email" type="email">'
                '<input type="submit" name="go"></form></html>')

        def fake_form(ip, tls, host, path, port=None, method="GET", body=None, headers=None, **kw):
            import urllib.parse as up
            probe = up.unquote_plus(body or "") + path
            text = ("check the manual that corresponds to your MySQL server" if "'" in probe else page)
            return {"status": 200, "len": len(text), "text": text, "elapsed": 0.1, "server": "nginx"}

        fm.fetch = fake_form
        rf = fm.audit("sqli_forms", "https://site.test/")
        self.assertEqual(rf["forms_found"], 1)
        self.assertTrue(any(f["test"] == "error_based" and f["param"] == "email"
                            and f.get("form", "").startswith("POST") for f in rf["findings"]))
        self.assertEqual(rf["verdict"], "вероятна SQL-инъекция")

        # обход входа: проверяем НЕ SQL-ошибку, а что форма ПРИНЯЛА инъекцию (успешный вход).
        # тавтология ' OR '1'='1 → редирект + сессия; контроль ' OR '1'='2 → обычный «invalid».
        lg = self.load("stres_test/sqli_tool")
        lg.resolve = lambda host: "93.184.216.34"
        login_page = ('<html><form action="/doLogin" method="post">'
                      '<input name="uid"><input name="passw" type="password">'
                      '<input type="submit" name="btnSubmit"></form></html>')

        def fake_login(ip, tls, host, path, port=None, method="GET", body=None, headers=None, **kw):
            import urllib.parse as up
            probe = up.unquote_plus(body or "")
            if "'1'='1" in probe:       # успешный вход по тавтологии
                return {"status": 302, "len": 0, "text": "", "elapsed": 0.1, "server": "x",
                        "location": "/bank/main.jsp", "set_cookie": "JSESSIONID=ABC; Path=/"}
            if method == "POST":        # любой другой логин (в т.ч. ' OR '1'='2) — неуспех
                return {"status": 200, "len": 40, "text": "Login Failed: invalid credentials",
                        "elapsed": 0.1, "server": "x", "location": "", "set_cookie": ""}
            return {"status": 200, "len": len(login_page), "text": login_page,  # GET страницы
                    "elapsed": 0.1, "server": "x", "location": "", "set_cookie": ""}

        lg.fetch = fake_login
        rl = lg.audit("sqli_forms", "https://site.test/login.jsp")
        byp = [f for f in rl["findings"] if f["test"] == "auth_bypass"]
        self.assertTrue(byp, rl["findings"])
        self.assertIn("форма приняла инъекцию", byp[0]["evidence"])
        self.assertEqual(byp[0]["confidence"], "высокая")

        # скрытое поле с данными (slug/symbol/id) инъектируется, а токен/nonce/CSRF — нет:
        # те отправляются дословно, иначе сервер отклонит запрос и признак не проявится.
        hd = self.load("stres_test/sqli_tool")
        hd.resolve = lambda host: "93.184.216.34"
        unit_page = ('<html><form action="/market-units" method="post">'
                     '<input type="hidden" name="action" value="save">'
                     '<input type="hidden" name="source_slug" value="cheems-pet">'
                     '<input type="hidden" name="csrf_token" value="a9f3b2c7d1e5f8a0b4c6d2e9f1a3">'
                     '<input name="units" value="0.001">'
                     '<input type="submit" name="go"></form></html>')
        seen_fields = {}

        def fake_units(ip, tls, host, path, port=None, method="GET", body=None, headers=None, **kw):
            import urllib.parse as up
            vals = dict(up.parse_qsl(body or "", keep_blank_values=True))
            for k, v in vals.items():
                seen_fields.setdefault(k, set()).add(v)
            # SQL-ошибка только если инъекция дошла до source_slug
            inj = "'" in (vals.get("source_slug", ""))
            text = ("check the manual that corresponds to your MySQL server" if inj else unit_page)
            return {"status": 200, "len": len(text), "text": text, "elapsed": 0.1,
                    "server": "openresty", "location": "", "set_cookie": ""}

        hd.fetch = fake_units
        rh = hd.audit("sqli_forms", "https://site.test/market-units")
        self.assertTrue(any(f["param"] == "source_slug" for f in rh["findings"]), rh["findings"])
        # csrf-токен слали ТОЛЬКО дословно — без кавычек инъекции
        self.assertTrue(all("'" not in v for v in seen_fields.get("csrf_token", set())),
                        seen_fields.get("csrf_token"))
        # токен не тестировали как поле инъекции
        self.assertFalse(any(f["param"] == "csrf_token" for f in rh["findings"]))

        # обход сайта: форму логина находим по ССЫЛКЕ с главной (не только на стартовой странице)
        cr = self.load("stres_test/sqli_tool")
        cr.resolve = lambda host: "93.184.216.34"
        home = '<html><a href="/login.jsp">вход</a><a href="https://other.test/x">внешняя</a></html>'
        login = '<form action="/doLogin" method="post"><input name="uid"><input name="passw" type="password"></form>'
        self.assertIn("/login.jsp", cr.find_links(home))

        def fake_site(ip, tls, host, path, port=None, method="GET", body=None, headers=None, **kw):
            p = path.split("?")[0]
            text = login if p == "/login.jsp" else (home if p in ("/", "") else "")
            return {"status": 200, "len": len(text), "text": text, "elapsed": 0.1, "server": "x",
                    "location": "", "set_cookie": ""}

        cr.fetch = fake_site
        pf = cr.crawl("1.1.1.1", True, "site.test", None, "/")
        actions = {cr.resolve_action(f["action"], pp, "site.test") for pp, f in pf}
        self.assertIn("/doLogin", actions)          # форма найдена по ссылке с главной
        self.assertNotIn(None, actions)             # чужой хост (other.test) в обход не попал

    def test_resilience_logic_and_guard(self):
        m = self.load("stres_test/resilience_tool")
        with self.assertRaises(SystemExit):  # внутренний адрес не проверяем
            m.resolve("192.168.1.1")
        codes, errors = m.tally([(200, 0.1, None), (200, 0.2, None), (429, 0.0, None), (None, 0.0, "timeout")])
        self.assertEqual(codes, {"200": 2, "429": 1})
        self.assertEqual(errors, {"timeout": 1})
        self.assertIn("p95_ms", m.latency([(200, 0.1, None), (200, 0.2, None), (200, 0.3, None)]))
        self.assertLessEqual(m.MAX_REQUESTS, 300)  # лимит остаётся жёстким
        m.resolve = lambda host: "93.184.216.34"
        m.scheme = lambda ip, host: True
        m.one = lambda ip, tls, host: (429, 0.05, None)  # сервер отвечает 429 — rate limit
        r = m.check("rate_limit_check", "site.test")
        self.assertTrue(r["rate_limited"])
        self.assertEqual((r["resolved_ip"], r["scheme"], r["mode"]), ("93.184.216.34", "https", "rate_limit_check"))

    def test_nmap_web_findings_and_resilience_surfaced(self):
        # _nmap_findings: VULNERABLE-находки + веб-NSE без слова VULNERABLE; обычные скрипты (http-title) — мимо
        h = {"vulns": [{"port": None, "script": "smb-vuln-ms17-010", "output": "VULNERABLE"}],
             "host_findings": [{"id": "http-title", "output": "Welcome"}],
             "ports": [{"port": "80/tcp", "findings": [
                 {"id": "http-sql-injection", "output": "Possible sqli for queries"},
                 {"id": "http-title", "output": "Home"}]}]}
        got = [x["script"] for x in agent._nmap_findings(h)]
        self.assertIn("smb-vuln-ms17-010", got)
        self.assertIn("http-sql-injection", got)   # без VULNERABLE, но дошла
        self.assertNotIn("http-title", got)         # безобидный скрипт не попал
        # сигнал по nmap использует расширенный сбор
        sig = agent.signals([("nmap", {"host": "1.2.3.4"}, {"hosts": [h]})])
        self.assertTrue(any("http-sql-injection" in s for s in sig))
        # resilience: verdict про отсутствие защиты поднимается в сигналы
        rv = agent.signals([("resilience_check", {"host": "a.com"},
                             {"verdict": "соединения с неполными заголовками держатся — нет защиты от slowloris"})])
        self.assertTrue(any("slowloris" in s for s in rv))

    def test_cve_intel(self):
        def run(folder, fn, fixture):
            m = self.load(folder)
            with unittest.mock.patch.object(c, "get", lambda *a, **k: fixture):
                return getattr(m, fn)("CVE-2021-44228")

        nvd = run("vuln/nvd", "lookup", {"vulnerabilities": [{"cve": {
            "id": "CVE-2021-44228", "published": "2021-12-10T00:00", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Log4Shell RCE"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/x"}}]},
            "weaknesses": [{"description": [{"value": "CWE-917"}]}], "references": [{"url": "https://a"}]}}]})
        self.assertEqual((nvd["cvss"], nvd["severity"]), (10.0, "CRITICAL"))
        self.assertIn("CWE-917", nvd["cwe"])
        kev = run("vuln/cisa_kev", "check", {"catalogVersion": "1", "vulnerabilities": [{
            "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
            "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known", "requiredAction": "patch"}]})
        self.assertTrue(kev["known_exploited"])
        self.assertEqual(kev["ransomware"], "Known")
        self.assertFalse(run("vuln/cisa_kev", "check", {"vulnerabilities": []})["known_exploited"])
        self.assertAlmostEqual(run("vuln/epss", "lookup", {"data": [{"epss": "0.99999", "percentile": "1.0", "date": "2027-01-01"}]})["epss"], 0.99999)
        osv = run("vuln/osv", "lookup", {"id": "CVE-2021-44228", "aliases": ["GHSA-jfh8-c2jp-5v3q"], "summary": "Log4Shell",
                                         "affected": [{"package": {"name": "log4j-core", "ecosystem": "Maven"}}],
                                         "severity": [{"score": "CVSS:3.1/x"}], "references": [{"url": "https://a"}]})
        self.assertIn("GHSA-jfh8-c2jp-5v3q", osv["aliases"])
        self.assertIn("log4j-core", osv["affected_packages"])
        # Vulners: парсер реального формата (CVSS в metrics, эксплойты в enchantments.dependencies)
        vul = self.load("vuln/vulners").parse("CVE-2021-44228", {
            "title": "Log4Shell", "description": "RCE", "href": "https://cve.org/x",
            "cvss": {"score": 0.0}, "epss": [{"epss": 0.99999}],
            "metrics": {"adp": {"cvss31": {"baseScore": 10.0}}, "cna": {"cvss31": {"baseScore": 9.0}}},
            "enchantments": {"score": {"value": 9.1}, "dependencies": {"references": [
                {"type": "metasploit", "idList": ["MSF:EXPLOIT-X"]},
                {"type": "exploitdb", "idList": ["EDB-ID:50590"]},
                {"type": "redhat", "idList": ["RHSA-1"]}]}}})
        self.assertEqual(vul["cvss"], 10.0)           # берём максимум из metrics
        self.assertEqual(vul["ai_score"], 9.1)
        self.assertTrue(vul["has_exploit"])
        self.assertEqual(vul["exploit_count"], 2)     # redhat не считается эксплойтом
        self.assertEqual(vul["exploit_sources"], ["exploitdb", "metasploit"])
        self.assertTrue(vul["exploits"][0].startswith("exploitdb"))  # actionable-типы впереди (не срежет лимит)

    def test_cve_autonomy_and_guard(self):
        with unittest.mock.patch.object(agent, "run", return_value={"cve": "CVE-2021-44228", "source": "NVD", "cvss": 10.0}):
            r = agent.execute("cve_lookup", {"cve": "CVE-2021-44228"}, agent.Allowed())  # cve разрешён без привязки к цели
        self.assertNotIn("error", r)
        calls = [
            ("nmap", {"host": "1.2.3.4", "mode": "vulns"}, {"hosts": [{"ip": "1.2.3.4", "ports": [], "host_findings": [],
             "vulns": [{"port": "80/tcp", "script": "x", "output": "VULNERABLE CVE-2011-3192 and CVE-2021-44228"}]}]}),
            ("shodan_internetdb", {"ip": "1.2.3.4"}, {"vulns": ["CVE-2017-5638"]}),
        ]
        self.assertEqual(set(agent.collect_cves(calls)), {"CVE-2011-3192", "CVE-2021-44228", "CVE-2017-5638"})
        s = " ".join(agent.signals([
            ("cve_exploited", {"cve": "CVE-2021-44228"}, {"known_exploited": True, "date_added": "2021-12-10", "ransomware": "Known"}),
            ("cve_epss", {"cve": "CVE-2021-44228"}, {"epss": 0.99}),
            ("cve_lookup", {"cve": "CVE-2021-44228"}, {"cvss": 10.0, "severity": "CRITICAL"}),
        ]))
        self.assertIn("активно эксплуатируется", s)
        self.assertIn("EPSS", s)
        self.assertIn("CVSS 10.0", s)
        f = agent.facts([("cve_exploited", {"cve": "CVE-2021-44228"},
                          {"known_exploited": True, "vendor": "Apache", "product": "Log4j2", "date_added": "2021-12-10", "ransomware": "Known"})])
        self.assertIn("эксплуатируется в реальных атаках", f)

    def test_testssl_parse_and_integration(self):
        m = self.load("scan/testssl")
        data = [
            {"id": "heartbleed", "severity": "CRITICAL", "finding": "vulnerable", "cve": "CVE-2014-0160"},
            {"id": "TLS1", "severity": "LOW", "finding": "offered"},
            {"id": "overall_grade", "severity": "OK", "finding": "A"},
            {"id": "ROBOT", "severity": "OK", "finding": "not vulnerable, OK", "cve": "CVE-2017-17382"},
        ]
        r = m.parse("site.test", "1.2.3.4", "vulns", data)
        self.assertEqual(r["resolved_ip"], "1.2.3.4")
        self.assertEqual(r["findings"][0]["severity"], "CRITICAL")  # отсортировано по тяжести
        self.assertIn("CVE-2014-0160", r["cves"])
        self.assertNotIn("overall_grade", [f["id"] for f in r["findings"]])  # severity OK отброшен
        # CVE из проверки с результатом «not vulnerable» (severity OK) НЕ попадает в cves —
        # иначе неуязвимая цель оказалась бы в плане эксплуатации (ложное срабатывание).
        self.assertNotIn("CVE-2017-17382", r["cves"])
        self.assertNotIn("CVE-2017-17382", agent.collect_cves([("tls_audit", {"host": "site.test"}, r)]))
        calls = [("tls_audit", {"host": "site.test"}, r)]
        self.assertIn("CVE-2014-0160", agent.collect_cves(calls))
        self.assertIn("аудит TLS нашёл проблемы", " ".join(agent.signals(calls)))
        self.assertIn("heartbleed", agent.facts(calls))

    def test_http_fingerprint_parse(self):
        hx = self.load("scan/httpx")
        r = hx.parse("site.test", [
            '{"url":"https://site.test","status_code":200,"title":"Home","webserver":"nginx","tech":["WordPress","PHP"],"a":["1.2.3.4"]}',
            'not json',
        ])
        self.assertEqual(r["results"][0]["webserver"], "nginx")
        self.assertIn("WordPress", r["results"][0]["tech"])
        self.assertEqual(r["results"][0]["ip"], "1.2.3.4")
        self.assertIn("httpx", agent.facts([("http_fingerprint", {"host": "site.test"}, r)]))

        ww = self.load("scan/whatweb")
        w = ww.parse("site.test", [{"http_status": 200, "plugins": {
            "WordPress": {"version": ["6.4"]}, "nginx": {"version": []}, "PHP": {"version": ["8.1"]}}}])
        self.assertEqual(w["http_status"], 200)
        self.assertIn("WordPress 6.4", w["technologies"])
        self.assertIn("WhatWeb", agent.facts([("whatweb", {"host": "site.test"}, w)]))

if __name__ == "__main__":
    unittest.main()
