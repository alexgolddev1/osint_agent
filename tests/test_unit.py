"""Проверки без сети и модели: python -m unittest tests.test_unit"""
import unittest
from agent import agent
from common import client as c
from common.compact import compact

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
        replies = iter([call("rdap", domain="a.com"), call("rdap", domain="a.com"), {"content": "готово"}])
        answer, calls = agent.ask("a.com", chat=lambda m: next(replies), execute=lambda *a: {"ok": 1})
        self.assertEqual((answer, len(calls)), ("готово", 1))
        answer, _ = agent.ask("a.com", chat=lambda m: call("rdap", domain="a.com"), execute=lambda *a: {})
        self.assertIn("лимит", answer)

if __name__ == "__main__":
    unittest.main()
