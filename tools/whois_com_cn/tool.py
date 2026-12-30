import sys
from common import client as c
from playwright.sync_api import sync_playwright

if len(sys.argv) != 2:
    sys.exit("Нужен домен")
d = c.domain(sys.argv[1])
with sync_playwright() as p:
    browser = p.chromium.launch()
    try:
        page = browser.new_page()
        r = page.goto(f"https://whois.com.cn/{d}", wait_until="domcontentloaded", timeout=45000)
        if not r or not r.ok:
            sys.exit("Сайт не отдал страницу, повторов не будет")
        c.out({"source": "whois.com.cn", "domain": d, "text": page.inner_text("body")})
    finally:
        browser.close()
