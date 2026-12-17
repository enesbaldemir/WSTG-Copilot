"""
Attack Surface Discovery — hedefin subdomain/endpoint/teknoloji/API yüzeyini
çıkarır ve bulunanları WSTG test maddeleriyle ilişkilendirir.

Tasarım ilkeleri (bilerek konuldu, gevşetilmemeli):
  - Bu modül sadece kullanıcının KENDİ backend'inde, KENDİ makinesinde
    çalışır ve yalnızca kullanıcının açıkça belirttiği hedefe karşı
    istek atar. Anthropic/Claude bu isteği çalıştırmaz.
  - Her çağrı `confirm_authorized=True` şartına bağlıdır (app.py'de
    kontrol edilir); bu modül kendi başına bir yetkilendirme kararı
    vermez, sadece isteği taşır.
  - SSRF koruması: hedef çözümlenen IP'ler private/loopback/link-local/
    reserved ise reddedilir (örn. 127.0.0.1, 169.254.169.254 cloud
    metadata, RFC1918 iç ağlar) — pentester'ın kendi altyapısına ya da
    bulut metadata servisine yanlışlıkla istek atılmasını engeller.
  - Aktif keşif KASITLI olarak hafif tutulur: tek bir HTTP isteğiyle
    fingerprint + küçük, iyi bilinen (WSTG'nin zaten önerdiği) bir yol
    listesi kontrolü. Büyük wordlist'lerle brute-force / dizin fuzzing
    burada YAPILMAZ — bu, WSTG checklist'inin kendi "nasıl test edilir"
    adımlarında zaten manuel olarak önerilen kapsamla sınırlıdır.
  - Zaman aşımı ve sayı sınırları sabittir, çağıran taraf büyütemez.
  - Yönlendirmeler otomatik izlenmez: her adımda yeni adres yeniden SSRF
    kontrolünden geçer (en fazla MAX_REDIRECTS adım).
  - Alt alan adlarına (sürüm/teknoloji tespiti için) yalnızca proje
    kapsamında "in-scope" olanlara, her birine TEK bir GET isteği atılır;
    kapsam dışı ya da kapsamı bilinmeyen alt alan adlarına istek gitmez.
"""

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests

REQUEST_TIMEOUT = 6
MAX_SUBDOMAINS = 15
MAX_LINKS = 40
MAX_REDIRECTS = 3
MAX_HOST_FINGERPRINTS = 10   # kapsamdaki alt alan adlarından en fazla bu kadarına istek atılır
HOST_FINGERPRINT_WORKERS = 4
USER_AGENT = "WSTG-Copilot-Recon/1.0 (+authorized-pentest-workspace)"

# WSTG'nin kendi "Review Old Backup and Unreferenced Files" /
# "Enumerate Admin Interfaces" adımlarında zaten önerdiği, iyi bilinen,
# küçük bir kontrol listesi. Kasıtlı olarak kısa tutuldu.
WELL_KNOWN_PATHS = [
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    "api", "api/v1", "graphql", "swagger.json", "openapi.json", "api-docs",
    "login", "admin", "administrator", "wp-admin", "wp-login.php",
    ".env", ".git/config", "backup.zip", "server-status", "actuator", "debug",
]

# ---------------------------------------------------------------- teknoloji ve sürüm tespiti
# Tespit yalnızca hedefin kendi yanıtından yapılır (başlıklar, çerez adları,
# HTML). Genel kelime aramasından kaçınılır ("react" kelimesi geçen her sayfa
# React kullanıyor sayılmasın); işaretler başlık ya da belirli HTML/dosya
# kalıplarıyla sınırlıdır. Sürüm yalnızca yanıtta açıkça yazıyorsa verilir.

_VERSION_CORE = r"\d+(?:\.\d+){0,3}[a-z]{0,2}(?:[-+~][0-9A-Za-z.~]{1,24})?"
_VERSION = "(" + _VERSION_CORE + ")"

# Server / X-Powered-By başlığındaki ürün adlarının okunur karşılıkları
_PRODUCT_NAMES = {
    'nginx': 'nginx', 'apache': 'Apache', 'microsoft-iis': 'IIS', 'openresty': 'OpenResty',
    'litespeed': 'LiteSpeed', 'cloudflare': 'Cloudflare', 'gunicorn': 'Gunicorn', 'uvicorn': 'Uvicorn',
    'caddy': 'Caddy', 'jetty': 'Jetty', 'apache-coyote': 'Apache Tomcat', 'kestrel': 'Kestrel',
    'envoy': 'Envoy', 'werkzeug': 'Werkzeug', 'python': 'Python', 'php': 'PHP', 'express': 'Express.js',
    'asp.net': 'ASP.NET', 'next.js': 'Next.js', 'servlet': 'Java Servlet', 'jsp': 'JSP',
    'phusion passenger': 'Phusion Passenger', 'openssl': 'OpenSSL', 'mod_ssl': 'mod_ssl',
    'amazons3': 'Amazon S3', 'awselb': 'AWS ELB', 'gws': 'Google Web Server', 'tengine': 'Tengine',
}
# Bu ürünlerin başlıktaki numarası asıl ürünün sürümü değildir (ör. Coyote 1.1 != Tomcat sürümü)
_VERSION_NOT_PRODUCT = {'apache-coyote'}
_OS_HINTS = {'ubuntu': 'Ubuntu', 'debian': 'Debian', 'centos': 'CentOS', 'red hat': 'Red Hat',
             'win32': 'Windows', 'win64': 'Windows', 'unix': 'Unix', 'fedora': 'Fedora', 'freebsd': 'FreeBSD'}

# (regex, ad) -- ilk yakalama grubu varsa sürümdür
_COOKIE_SIGNATURES = [
    (re.compile(r"\blaravel_session\b", re.I), "Laravel"),
    (re.compile(r"\bPHPSESSID\b"), "PHP"),
    (re.compile(r"\bJSESSIONID\b"), "Java"),
    (re.compile(r"\bASP\.NET_SessionId\b", re.I), "ASP.NET"),
    (re.compile(r"\bcsrftoken\b"), "Django"),
    (re.compile(r"\bconnect\.sid\b"), "Express.js"),
    (re.compile(r"\bwordpress_[0-9a-f]{8,}|\bwp-settings-", re.I), "WordPress"),
    (re.compile(r"\bci_session\b"), "CodeIgniter"),
    (re.compile(r"\b_rails_session\b|\b_session_id\b"), "Ruby on Rails"),
]
_BODY_SIGNATURES = [
    (re.compile(r"/wp-(?:content|includes)/", re.I), "WordPress"),
    (re.compile(r"\bng-version=[\"']" + _VERSION, re.I), "Angular"),
    (re.compile(r"jquery[-.@/]" + _VERSION + r"(?:/(?:dist/)?jquery)?(?:\.slim)?(?:\.min)?\.js", re.I), "jQuery"),
    (re.compile(r"jquery(?:\.slim)?(?:\.min)?\.js", re.I), "jQuery"),
    (re.compile(r"bootstrap[@/-]" + _VERSION + r"[/.]", re.I), "Bootstrap"),
    (re.compile(r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)", re.I), "Bootstrap"),
    (re.compile(r"react(?:-dom)?@" + _VERSION, re.I), "React"),
    (re.compile(r"data-reactroot|react-dom(?:\.production)?(?:\.min)?\.js", re.I), "React"),
    (re.compile(r"vue@" + _VERSION, re.I), "Vue.js"),
    (re.compile(r"\bdata-v-[0-9a-f]{8}\b|vue(?:\.global)?(?:\.prod)?(?:\.min)?\.js", re.I), "Vue.js"),
    (re.compile(r"__NEXT_DATA__|/_next/static/", re.I), "Next.js"),
    (re.compile(r"__NUXT__|/_nuxt/", re.I), "Nuxt"),
    (re.compile(r"/sites/(?:default|all)/(?:files|modules|themes)/", re.I), "Drupal"),
    (re.compile(r"/media/jui/|/components/com_", re.I), "Joomla"),
    (re.compile(r"[\"'/]graphql[\"'/?]", re.I), "GraphQL"),
]
_GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']{1,120})[\"']"
                        r"|<meta[^>]+content=[\"']([^\"']{1,120})[\"'][^>]*name=[\"']generator[\"']", re.I)
_SAFE_NAME = re.compile(r"[^A-Za-z0-9 .!_+#-]")


def _clean_name(name):
    return _SAFE_NAME.sub('', str(name or '')).strip()[:40]


def _clean_version(version):
    m = re.fullmatch(_VERSION_CORE, str(version or '').strip())
    return m.group(0) if m else None


def _add(found, name, version, source):
    name = _clean_name(name)
    if not name:
        return
    version = _clean_version(version)
    current = found.get(name.lower())
    if current is None:
        found[name.lower()] = {'name': name, 'version': version, 'source': source}
    elif version and not current['version']:
        current['version'] = version
        current['source'] = source


def _parse_products(value, source, found):
    """'nginx/1.18.0 (Ubuntu)', 'Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f', 'PHP/8.1.2'"""
    for m in re.finditer(r"([A-Za-z][A-Za-z0-9 ._-]{0,30}?)(?:/(\S+))?(?:\s+\(([^)]{1,40})\))?(?=\s|$|,)", value):
        raw, version, comment = m.group(1).strip(), m.group(2), m.group(3)
        if not raw:
            continue
        key = raw.lower()
        name = _PRODUCT_NAMES.get(key)
        if name is None:
            if not version:
                continue          # bilinmeyen ve sürümsüz kelimeler (ör. "Coyote") atlanır
            name = raw
        if key in _VERSION_NOT_PRODUCT:
            version = None
        _add(found, name, version, source)
        if comment:
            for hint, os_name in _OS_HINTS.items():
                if hint in comment.lower():
                    _add(found, os_name, None, source)


def fingerprint_tech(headers, body_text, cookie_names=()):
    """Yanıttan teknoloji listesi: [{name, version|None, source}].

    headers: dict benzeri (büyük/küçük harf duyarsız erişim beklenmez; anahtarlar
    küçük harfe çevrilir)."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    found = {}
    if h.get('server'):
        _parse_products(h['server'], 'Server', found)
    if h.get('x-powered-by'):
        _parse_products(h['x-powered-by'], 'X-Powered-By', found)
    if h.get('x-aspnet-version'):
        _add(found, 'ASP.NET', h['x-aspnet-version'], 'X-AspNet-Version')
    if h.get('x-aspnetmvc-version'):
        _add(found, 'ASP.NET MVC', h['x-aspnetmvc-version'], 'X-AspNetMvc-Version')
    if 'x-drupal-cache' in h or 'x-drupal-dynamic-cache' in h:
        _add(found, 'Drupal', None, 'X-Drupal-Cache')
    if 'cf-ray' in h:
        _add(found, 'Cloudflare', None, 'CF-Ray')
    generators = [h['x-generator']] if h.get('x-generator') else []
    body = (body_text or '')[:200000]
    generators += [a or b for a, b in _GENERATOR.findall(body)]
    for gen in generators:
        m = re.match(r"\s*([A-Za-z][A-Za-z0-9 .!_-]{0,30}?)\s+v?(\d[\w.+-]*)", gen)
        if m:
            _add(found, m.group(1).rstrip('!').strip(), m.group(2), 'meta generator')
        else:
            first = re.match(r"\s*([A-Za-z][A-Za-z0-9.!_-]{0,30})", gen)
            if first:
                _add(found, first.group(1).rstrip('!'), None, 'meta generator')
    cookies = ' '.join(cookie_names or [])
    set_cookie = h.get('set-cookie', '')
    for pattern, name in _COOKIE_SIGNATURES:
        if pattern.search(cookies) or pattern.search(set_cookie):
            _add(found, name, None, 'Cookie')
    for pattern, name in _BODY_SIGNATURES:
        m = pattern.search(body)
        if m:
            _add(found, name, m.group(1) if pattern.groups else None, 'HTML')
    return sorted(found.values(), key=lambda x: x['name'].lower())


def tech_labels(details):
    """Kayıt ve ekran için 'nginx 1.18.0' biçiminde etiketler."""
    return [f"{d['name']} {d['version']}" if d.get('version') else d['name'] for d in details]


# path/pattern -> WSTG test id eşleştirme kuralları.
WSTG_SURFACE_RULES = [
    (re.compile(r"/api(/|$|-)", re.I), ["WSTG-APIT-01", "WSTG-INPV-20"], "high", "API endpoint bulundu"),
    (re.compile(r"graphql", re.I), ["WSTG-APIT-01"], "high", "GraphQL endpoint bulundu"),
    (re.compile(r"swagger|openapi|api-docs", re.I), ["WSTG-APIT-01", "WSTG-INFO-04"], "medium", "API dokümantasyonu açık"),
    (re.compile(r"/login|/signin|/auth(?!or)", re.I), ["WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03", "WSTG-ATHN-04"], "high", "Kimlik doğrulama sayfası bulundu"),
    (re.compile(r"/register|/signup", re.I), ["WSTG-IDNT-02", "WSTG-IDNT-03", "WSTG-IDNT-04"], "medium", "Kayıt fonksiyonu bulundu"),
    (re.compile(r"/reset|/forgot", re.I), ["WSTG-ATHN-09"], "medium", "Şifre sıfırlama fonksiyonu bulundu"),
    (re.compile(r"/admin|/administrator|wp-admin|wp-login", re.I), ["WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-CONF-05"], "high", "Yönetim arayüzü bulundu"),
    (re.compile(r"/upload", re.I), ["WSTG-BUSL-08", "WSTG-BUSL-09"], "high", "Dosya yükleme fonksiyonu bulundu"),
    (re.compile(r"\.git/config|\.env\b|backup\.zip|\.bak\b|\.old\b", re.I), ["WSTG-CONF-04"], "high", "Hassas/yedek dosya açık olabilir"),
    (re.compile(r"server-status|actuator|debug", re.I), ["WSTG-CONF-02"], "medium", "Yönetim/tanılama endpoint'i açık"),
    (re.compile(r"robots\.txt|sitemap\.xml", re.I), ["WSTG-INFO-03"], "info", "Metafile incelenmeli"),
]


class ReconError(Exception):
    pass


def _is_public_hostname(hostname):
    """SSRF koruması: hostname'in çözümlendiği TÜM IP'ler public/global olmalı."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False, []
    ips = sorted({info[4][0] for info in infos})
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, ips
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
            return False, ips
    return True, ips


def normalize_target(raw_target):
    raw_target = (raw_target or "").strip()
    if not raw_target:
        raise ReconError("Hedef boş olamaz.")
    if not re.match(r"^https?://", raw_target, re.I):
        raw_target = "https://" + raw_target
    parsed = urlparse(raw_target)
    hostname = parsed.hostname
    if not hostname:
        raise ReconError("Geçersiz hedef.")
    if not re.match(r"^[a-zA-Z0-9.-]+$", hostname):
        raise ReconError("Geçersiz hedef adı.")
    ok, ips = _is_public_hostname(hostname)
    if not ok:
        raise ReconError(
            "Bu hedef genel (public) bir DNS kaydına çözülmüyor veya özel/yerel bir "
            "IP aralığına işaret ediyor (SSRF koruması). Yalnızca dışa açık, test "
            "yetkiniz olan hedefleri girin."
        )
    return hostname, f"{parsed.scheme}://{hostname}", ips


def discover_subdomains(domain, limit=MAX_SUBDOMAINS):
    """crt.sh Certificate Transparency loglarından PASİF subdomain keşfi.
    Hedefe hiçbir istek atmaz — sadece kamuya açık CT log veritabanını sorgular."""
    found = set()
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
        )
        if resp.ok:
            for entry in resp.json():
                for name in str(entry.get("name_value", "")).split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(domain) and re.match(r"^[a-z0-9.-]+$", name):
                        found.add(name)
    except Exception:
        pass  # crt.sh erişilemezse sessizce boş liste ile devam edilir
    found.add(domain)
    return sorted(found)[:limit]


def resolve_live_hosts(hostnames):
    live = []
    for h in hostnames:
        ok, ips = _is_public_hostname(h)
        if ok and ips:
            live.append({"host": h, "ips": ips})
    return live


def fetch(url, path=""):
    """Tek GET; yönlendirmeler elle izlenir ve her yeni adres SSRF kontrolünden
    geçer (iç ağa/metadata servisine yönlendirme ile kaçılamasın)."""
    current = urljoin(url + "/", path)
    try:
        for _ in range(MAX_REDIRECTS + 1):
            resp = requests.get(
                current, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT},
                allow_redirects=False,
            )
            if resp.status_code not in (301, 302, 303, 307, 308) or not resp.headers.get('Location'):
                return resp
            nxt = urljoin(current, resp.headers['Location'])
            parsed = urlparse(nxt)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                return None
            ok, _ips = _is_public_hostname(parsed.hostname)
            if not ok:
                return None
            current = nxt
        return None
    except Exception:
        return None


def _response_tech(resp):
    if resp is None:
        return []
    try:
        cookie_names = list(resp.cookies.keys())
    except Exception:
        cookie_names = []
    return fingerprint_tech(dict(resp.headers), resp.text or '', cookie_names)


def fingerprint_host(host):
    """Kapsamdaki bir alt alan adının ana sayfasına TEK istek (önce https, olmazsa http)."""
    for scheme in ('https', 'http'):
        resp = fetch(f"{scheme}://{host}")
        if resp is not None:
            details = _response_tech(resp)
            return {'status': 'ok', 'httpStatus': resp.status_code, 'baseUrl': f"{scheme}://{host}",
                    'technologies': tech_labels(details), 'technologyDetails': details}
    return {'status': 'unreachable', 'httpStatus': None, 'baseUrl': None, 'technologies': [], 'technologyDetails': []}


def extract_links(html, base_url):
    links = set()
    forms = []
    for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.I):
        links.add(m.group(1))
    for m in re.finditer(r'src=["\']([^"\']+)["\']', html, re.I):
        links.add(m.group(1))
    for m in re.finditer(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>(.*?)</form>', html, re.I | re.S):
        action = m.group(1)
        opening_tag = m.group(0).split('>', 1)[0] + '>'
        method_m = re.search(r'method=["\'](\w+)["\']', opening_tag, re.I)
        has_file = bool(re.search(r'type=["\']file["\']', m.group(2), re.I))
        forms.append({"action": action, "method": (method_m.group(1) if method_m else "GET").upper(), "hasFileInput": has_file})

    base_host = urlparse(base_url).netloc
    same_domain_paths = set()
    for link in links:
        if link.startswith("#") or link.startswith("mailto:") or link.startswith("javascript:"):
            continue
        absolute = urljoin(base_url, link)
        parsed = urlparse(absolute)
        if parsed.netloc == base_host and parsed.path:
            same_domain_paths.add(parsed.path)
    return sorted(same_domain_paths)[:MAX_LINKS], forms


def map_to_wstg(paths, forms, cookies_present):
    suggestions = {}

    def add(ids, level, reason):
        for tid in ids:
            entry = suggestions.setdefault(tid, {"level": level, "reasons": set()})
            # en yüksek öncelik seviyesini koru
            order = {"high": 3, "medium": 2, "low": 1, "info": 0}
            if order.get(level, 0) > order.get(entry["level"], 0):
                entry["level"] = level
            entry["reasons"].add(reason)

    for p in paths:
        for pattern, ids, level, reason in WSTG_SURFACE_RULES:
            if pattern.search(p):
                add(ids, level, f"{reason}: {p}")

    for f in forms:
        if f["hasFileInput"]:
            add(["WSTG-BUSL-08", "WSTG-BUSL-09"], "high", f"Dosya yükleme formu: {f['action'] or '(mevcut sayfa)'}")
        if f["method"] == "POST":
            add(["WSTG-SESS-05"], "medium", f"POST formu (CSRF kontrolü gerekli): {f['action'] or '(mevcut sayfa)'}")

    if cookies_present:
        add(["WSTG-SESS-01", "WSTG-SESS-02", "WSTG-SESS-09"], "medium", "Cookie kullanımı tespit edildi")

    return {
        tid: {"level": v["level"], "reasons": sorted(v["reasons"])}
        for tid, v in suggestions.items()
    }


def run_discovery(raw_target, host_allowed=None):
    """host_allowed(host) -> bool: alt alan adının sürüm/teknoloji tespiti için
    istek atılmasına izin var mı (proje kapsamında "in-scope" mu). None ise
    alt alan adlarına hiç istek atılmaz; yalnızca liste döner."""
    hostname, base_url, _ips = normalize_target(raw_target)

    subdomains_raw = discover_subdomains(hostname)
    live_hosts = resolve_live_hosts(subdomains_raw)

    resp = fetch(base_url)
    technologies = []
    tech_details = []
    endpoints = []
    forms = []
    cookies_present = False
    interesting_paths = []

    if resp is not None:
        body_text = resp.text if resp.text else ""
        tech_details = _response_tech(resp)
        technologies = tech_labels(tech_details)
        cookies_present = bool(resp.cookies) or "set-cookie" in [h.lower() for h in resp.headers.keys()]
        endpoints, forms = extract_links(body_text, base_url)

        for path in WELL_KNOWN_PATHS:
            r = fetch(base_url, path)
            if r is not None and r.status_code < 400:
                interesting_paths.append({"path": "/" + path, "status": r.status_code})

    all_paths = list(dict.fromkeys(endpoints + [p["path"] for p in interesting_paths]))
    suggestions = map_to_wstg(all_paths, forms, cookies_present)

    apis = [p for p in all_paths if re.search(r"/api(/|$)|graphql", p, re.I)]

    # Alt alan adları: liste her zaman döner; istek yalnızca kapsamdakilere.
    hosts = [{'host': hostname, 'ips': _ips, 'scope': 'target', 'status': 'ok' if resp is not None else 'unreachable',
              'httpStatus': resp.status_code if resp is not None else None, 'baseUrl': base_url,
              'technologies': technologies, 'technologyDetails': tech_details}]
    to_scan = []
    for entry in live_hosts:
        sub = entry['host']
        if sub == hostname:
            continue
        item = {'host': sub, 'ips': entry['ips'], 'httpStatus': None, 'baseUrl': None,
                'technologies': [], 'technologyDetails': []}
        if host_allowed is None:
            item.update(scope='unknown', status='skipped_no_project')
        elif not host_allowed(sub):
            item.update(scope='not_in_scope', status='skipped_scope')
        elif len(to_scan) >= MAX_HOST_FINGERPRINTS:
            item.update(scope='in', status='skipped_limit')
        else:
            item.update(scope='in', status='pending')
            to_scan.append(item)
        hosts.append(item)
    if to_scan:
        with ThreadPoolExecutor(max_workers=HOST_FINGERPRINT_WORKERS) as pool:
            for item, result in zip(to_scan, pool.map(lambda it: fingerprint_host(it['host']), to_scan)):
                item.update(result)

    return {
        "target": hostname,
        "baseUrl": base_url,
        "subdomains": [h["host"] for h in live_hosts],
        "technologies": technologies,
        "technologyDetails": tech_details,
        "hosts": hosts,
        "endpoints": endpoints,
        "apis": apis,
        "interestingPaths": interesting_paths,
        "forms": forms,
        "cookiesPresent": cookies_present,
        "suggestions": suggestions,
    }
