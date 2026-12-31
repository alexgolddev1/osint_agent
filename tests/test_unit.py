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
               '</ports><os><osmatch name="Linux 3.X" accuracy="95"/></os></host></nmaprun>')
        r = self.nmap().parse("45.33.32.156", xml)
        self.assertEqual([p["port"] for p in r["ports"]], ["22/tcp", "23/tcp", "80/tcp"])  # closed отброшен
        self.assertEqual([x["script"] for x in r["vulns"]], ["http-vuln-x"])  # vulns — список словарей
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
        self.assertFalse(agent.wants_active("сделай отчёт по a.com"))
        goals = {"a.com"}
        calls = [
            ("crtsh", {"domain": "a.com"}, {"names": ["a.com", "x.a.com", "y.a.com", "*.a.com"], "total": 4, "source": "crt.sh"}),
            ("dns", {"domain": "a.com"}, {"A": ["1.2.3.4"]}),
        ]
        seen = []
        def fake(name, args, allowed):
            v = next(iter(args.values()))
            seen.append((name, v, args.get("mode")))
            return {"A": ["5.6.7.8"]} if name == "dns" else {"ok": 1}
        agent.recon(goals, calls, agent.Allowed(goals), active=True, execute=fake)
        self.assertIn(("dns", "x.a.com", None), seen)  # пивот на поддомены
        self.assertIn(("dns", "y.a.com", None), seen)
        self.assertIn(("open_page", "https://x.a.com/", None), seen)  # бегло открыли страницу поддомена
        self.assertNotIn("*.a.com", [v for _, v, _ in seen])  # wildcard пропущен
        self.assertIn(("rdap_ip", "5.6.7.8", None), seen)  # IP поддомена проверен
        self.assertIn(("nmap", "1.2.3.4", "ports"), seen)  # скан по уникальным IP, не по хостам
        self.assertIn(("nmap", "5.6.7.8", "ports"), seen)
        self.assertIn(("nmap", "1.2.3.4", "vulns"), seen)  # уязвимости на основном IP
        self.assertEqual(len([s for s in seen if s[0] == "nmap" and s[2] == "ports"]), 2)  # один скан на IP, без дублей
        seen.clear()
        agent.recon({"a.com"}, [("crtsh", {"domain": "a.com"}, {"names": ["x.a.com"], "total": 1, "source": "crt.sh"})],
                    agent.Allowed({"a.com"}), active=False, execute=fake)
        self.assertFalse([s for s in seen if s[0] == "nmap"])  # без намерения сканировать nmap не запускается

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

if __name__ == "__main__":
    unittest.main()
