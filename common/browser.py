"""Получает данные с сайтов через Chromium. Капчу и защиту от ботов не обходит: возвращает ошибку."""
import ipaddress, re, socket, sys, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from common import client as c

BLOCKED = ("just a moment", "performing security verification", "validation required", "verify you are human",
           "access denied", "too many requests", "human verification", "请输入验证码", "安全验证")

def find(text, **patterns):
    result = {}
    for k, p in patterns.items():
        m = re.search(p, text, re.I)
        if m and m[1].strip(" -"):
            result[k] = m[1].strip()[:300]
    return result

def myip_ms(t):
    r = find(t, location=r"IP Location:\s*(.+)", reverse_dns=r"IP Reverse DNS \(Host\):\s*(.+)", owner=r"IP Owner:\s*(.+)",
             range=r"Owner IP Range:\s*([\d.]+ - [\d.]+)", sites_now=r"([\d,]+) are live websites using this IP",
             sites_before=r"([\d,]+) live websites used this IP")
    now = re.search(r"Websites on this IP Now:(.*?)(?:Websites on this IP Before|Not Working|Nameservers on)", t, re.S)
    if now:
        r["examples"] = re.findall(r"([\w.-]+\.\w{2,}) \(#", now[1])[:12]
    return r

def aizhan(t):
    return find(t, title=r"网站标题 \d+ 个字符 (.+?)(?: 一般不超过|\n)", alexa_rank=r"世界排名：([\d,]+)", visits_day_estimate=r"预估日均IP≈(\d+)",
                backlinks=r"反链总数：(\d+)", server=r"服务器类型\s+([\x21-\x7e][\x20-\x7e]*)", icp=r"备案号：?\s*(\S*ICP\S+)")

def whois_com(t):
    return find(t, registrar=r"Registrar:\s*(.+)", registered=r"Registered On:\s*(.+)", expires=r"Expires On:\s*(.+)",
                organization=r"Organization:\s*(.+)", country=r"Country:\s*(.+)")

def aliyun_whois(t):
    return find(t, registrar=r"\nRegistrar:\s*(.+)", registered=r"Creation Date:\s*(.+)", expires=r"Expir\w+ Date:\s*(.+)",
                organization=r"Registrant Organization:\s*(.+)", country=r"Registrant Country:\s*(.+)", dnssec=r"DNSSEC:\s*(.+)")

def imfirewall(t):
    r = find(t, country=r"国家: *(\S.*)", region=r"省份: *(\S.*)", city=r"城市: *(\S.*)")
    return {k: v for k, v in r.items() if v != "未知"}

# сайт: (тип цели, адрес, поле ввода, кнопка, разбор). Без поля цель подставляется в адрес.
SITES = {
    "myip_ms": ("ip", "https://myip.ms/info/whois/{}", None, None, myip_ms),
    "imfirewall": ("ip", "http://www.imfirewall.com/ip-mac-lookup/", "[name=search_input],#search_input", "[name=getinfo],#getinfo", imfirewall),
    "aizhan": ("domain", "https://www.aizhan.com/cha/{}/", None, None, aizhan),
    "whois_com": ("domain", "https://www.whois.com/whois/{}", None, None, whois_com),
    "aliyun_whois": ("domain", "https://whois.aliyun.com/", "[name=domain]", "[name=btnWhois],#btnWhois", aliyun_whois),
}

@lru_cache(maxsize=None)
def public(host):
    """Внутренние адреса закрыты: страница не должна читать вашу сеть."""
    try:
        return all(ipaddress.ip_address(a[4][0].split("%")[0]).is_global for a in socket.getaddrinfo(host, None))
    except (OSError, ValueError):
        return False

def body_text(page):
    text = re.sub(r"[ \t\xa0]+", " ", page.inner_text("body"))
    return re.sub(r"\s*\n\s*", "\n", text).strip()

def with_page(work):
    """Открывает чистый браузер и передаёт страницу в work. Любой сбой становится {"error": ...}."""
    from playwright.sync_api import Error, sync_playwright
    def route(r):
        host = urllib.parse.urlsplit(r.request.url).hostname
        if r.request.resource_type in ("image", "media", "font") or (host and not public(host)):
            r.abort()
        else:
            r.continue_()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--disable-dev-shm-usage"])
            try:
                page = browser.new_context(accept_downloads=False, service_workers="block").new_page()
                page.set_default_timeout(20000)
                page.route("**/*", route)
                return work(page)
            finally:
                browser.close()
    except Error as e:
        return {"error": "браузер: " + str(e).splitlines()[0][:150]}

def open_checked(page, address):
    r = page.goto(address, wait_until="domcontentloaded")
    status = r.status if r else 0
    page.wait_for_timeout(1500)
    text = body_text(page)
    if any(b in text[:1500].lower() for b in BLOCKED):
        return text, {"error": f"сайт требует капчу или закрыл доступ (HTTP {status})"}
    if status >= 400:
        return text, {"error": f"сайт ответил HTTP {status}"}
    return text, None

def lookup(site, value):
    kind, address, field, button, parse = SITES[site]
    def work(page):
        text, error = open_checked(page, address.format(value))
        if error:
            return error
        if field:
            page.fill(field, value)
            page.click(button)
        data = {}
        for _ in range(8):  # ждём, пока появятся данные
            data = parse(body_text(page))
            if len(data) >= 2:
                break
            page.wait_for_timeout(1000)
        return data or {"error": "данных о цели на странице нет"}
    return c.cached(f"browser:{site}:{value}", lambda: with_page(work))

def lookup_all(kind, value):
    names = [n for n, s in SITES.items() if s[0] == kind]
    with ThreadPoolExecutor(3) as ex:
        return dict(zip(names, ex.map(lambda n: lookup(n, value), names)))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None

def redirects(address):
    """Проходит HTTP-редиректы по одному и проверяет каждый адрес."""
    opener, chain = urllib.request.build_opener(NoRedirect), []
    for _ in range(10):
        if not public(urllib.parse.urlsplit(address).hostname or ""):
            return chain, "адрес не найден или находится во внутренней сети"
        try:
            with opener.open(urllib.request.Request(address, headers={"User-Agent": "Mozilla/5.0 osint-toolkit/0.1"}), timeout=15) as r:
                status, target = r.status, None
        except urllib.error.HTTPError as e:
            status, target = e.code, e.headers.get("Location") if 300 <= e.code < 400 else None
        except (OSError, ValueError) as e:
            return chain, f"нет ответа: {type(e).__name__}"
        chain.append({"url": address, "status": status})
        if not target:
            return chain, None
        address = urllib.parse.urljoin(address, target)
        if urllib.parse.urlsplit(address).scheme not in ("http", "https"):
            return chain, "редирект на недопустимый адрес"
    return chain, "слишком много редиректов"

def read_page(address):
    def make():
        chain, error = redirects(address)
        if error:
            return {"error": error, "redirects": chain}
        def work(page):
            text, problem = open_checked(page, chain[-1]["url"])
            if problem:
                return {**problem, "redirects": chain}
            host = urllib.parse.urlsplit(page.url).hostname
            links = page.eval_on_selector_all("a[href^=http]", "e => e.map(x => x.hostname)")
            meta = page.query_selector("meta[name=description], meta[property='og:description']")
            return {"final_url": page.url, "redirects": chain, "title": page.title()[:200],
                    "description": ((meta.get_attribute("content") if meta else "") or "")[:400],
                    "external_domains": sorted({h for h in links if h and h != host})[:25], "text": text[:6000]}
        return with_page(work)
    return c.cached("page:" + address, make)

def main(site):
    if len(sys.argv) < 2:
        sys.exit("Не указан аргумент")
    data = lookup(site, {"ip": c.ip, "domain": c.domain}[SITES[site][0]](sys.argv[1]))
    if "error" in data:
        sys.exit(data["error"])
    c.out(data)
