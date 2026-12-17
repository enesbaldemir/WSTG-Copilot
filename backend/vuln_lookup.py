"""
Tespit edilen sürümleri bilinen açıklarla (CVE) eşleştirme.

Kaynak: NIST National Vulnerability Database (NVD) CVE API 2.0
  https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=...&isVulnerable

Güvenlik ve gizlilik kararları (bilerek böyle):
  * Bu modül HEDEFE istek atmaz. Tek dış istek NVD'yedir ve yalnızca
    kullanıcı "Bilinen açıkları sorgula" düğmesine bastığında yapılır;
    sayfa açılışında ya da keşif sırasında otomatik sorgu YOKTUR.
  * NVD'ye yalnızca ürün tanımı (CPE: üretici, ürün, sürüm) gider; hedefin
    adı, adresi ya da proje bilgisi gönderilmez.
  * Sonuçlar "olası" açıklardır. Sürüm başlıktan okunur; dağıtım paketleri
    (Ubuntu, Debian, RHEL) güvenlik yamalarını sürüm numarasını değiştirmeden
    ekler. Bu yüzden hiçbir sonuç otomatik olarak bulguya dönüşmez; kullanıcı
    "Bulgu taslağı" ile kendisi oluşturur ve doğrular.
  * NVD hız sınırı: anahtarsız 30 saniyede 5 istek, anahtarla 50. İstekler
    süreç içinde sıraya konur; sonuçlar veritabanında 7 gün önbelleklenir.
    İsteğe bağlı anahtar: NVD_API_KEY ortam değişkeni (istek başlığında
    `apiKey` olarak gönderilir).
"""

import os
import re
import threading
import time
from urllib.parse import quote

import requests

NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
REQUEST_TIMEOUT = 25
RESULTS_PER_PAGE = 200
CACHE_TTL_SECONDS = 7 * 24 * 3600
MIN_INTERVAL_NO_KEY = 6.5      # 5 istek / 30 sn
MIN_INTERVAL_WITH_KEY = 0.7    # 50 istek / 30 sn
SUMMARY_MAX = 400
USER_AGENT = 'PentestWorkspace-VulnLookup/1.0'

# recon.fingerprint_tech'in ürettiği adlar -> NVD CPE (part, vendor, product).
# Bir ürünün NVD'de birden fazla üretici adı olabilir (ör. nginx F5'e geçti).
CPE_MAP = {
    'nginx': [('a', 'f5', 'nginx'), ('a', 'nginx', 'nginx')],
    'apache': [('a', 'apache', 'http_server')],
    'apache tomcat': [('a', 'apache', 'tomcat')],
    'iis': [('a', 'microsoft', 'internet_information_services')],
    'php': [('a', 'php', 'php')],
    'openssl': [('a', 'openssl', 'openssl')],
    'openresty': [('a', 'openresty', 'openresty')],
    'litespeed': [('a', 'litespeedtech', 'litespeed_web_server')],
    'jetty': [('a', 'eclipse', 'jetty')],
    'caddy': [('a', 'caddyserver', 'caddy')],
    'gunicorn': [('a', 'gunicorn', 'gunicorn')],
    'uvicorn': [('a', 'encode', 'uvicorn')],
    'werkzeug': [('a', 'palletsprojects', 'werkzeug')],
    'python': [('a', 'python', 'python')],
    'envoy': [('a', 'envoyproxy', 'envoy')],
    'phusion passenger': [('a', 'phusion', 'passenger')],
    'express.js': [('a', 'expressjs', 'express')],
    'next.js': [('a', 'vercel', 'next.js')],
    'wordpress': [('a', 'wordpress', 'wordpress')],
    'drupal': [('a', 'drupal', 'drupal')],
    'jquery': [('a', 'jquery', 'jquery')],
    'bootstrap': [('a', 'getbootstrap', 'bootstrap')],
    'react': [('a', 'facebook', 'react')],
    'vue.js': [('a', 'vuejs', 'vue.js')],
    'vue': [('a', 'vuejs', 'vue.js')],
}

# Web sunucusu mu (WSTG-INFO-02) yoksa uygulama/çatı/kütüphane mi (WSTG-INFO-08)?
WEB_SERVERS = {'nginx', 'apache', 'apache tomcat', 'iis', 'openresty', 'litespeed', 'jetty', 'caddy',
               'gunicorn', 'uvicorn', 'envoy', 'phusion passenger', 'openssl', 'werkzeug', 'cloudflare',
               'tengine', 'kestrel', 'gws', 'awselb', 'amazons3'}

_VERSION_RE = re.compile(r'^(\d+(?:\.\d+){0,3}[a-z]?)(.*)$')
_BACKPORT_RE = re.compile(r'(ubuntu|deb|debian|el\d|centos|fedora|rhel|amzn|suse|\+dfsg)', re.I)
_CVE_ID_RE = re.compile(r'^CVE-\d{4}-\d{4,7}$')

_lock = threading.Lock()
_last_request = [0.0]


class LookupError_(Exception):
    """NVD'ye ulaşılamadı ya da yanıt anlaşılamadı (kullanıcıya gösterilir)."""


def product_key(name):
    return (name or '').strip().lower()


def is_supported(name):
    return product_key(name) in CPE_MAP


def normalize_version(version):
    """'8.1.2-1ubuntu2.14' -> ('8.1.2', True). Sürüm yoksa/anlaşılmazsa (None, False)."""
    m = _VERSION_RE.match((version or '').strip())
    if not m:
        return None, False
    suffix = m.group(2) or ''
    return m.group(1), bool(_BACKPORT_RE.search(suffix))


def cpe_names(name, version):
    clean, _ = normalize_version(version)
    if not clean:
        return []
    # CPE'de özel karakterler kaçışlanır; sürümlerimiz yalnızca [0-9a-z.] içerir.
    return ['cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*' % (part, vendor, product, clean)
            for part, vendor, product in CPE_MAP.get(product_key(name), [])]


def _text(value, limit):
    value = ' '.join(str(value or '').split())
    return value if len(value) <= limit else value[:limit - 1].rstrip() + '…'


def _best_metric(metrics):
    """CVSS 3.1 > 3.0 > 4.0 > 2.0; 'Primary' (NVD) kaynağı tercih edilir."""
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40', 'cvssMetricV2'):
        items = metrics.get(key) or []
        if not isinstance(items, list) or not items:
            continue
        items = sorted(items, key=lambda m: 0 if (m or {}).get('type') == 'Primary' else 1)
        m = items[0] or {}
        data = m.get('cvssData') or {}
        score = data.get('baseScore')
        try:
            score = float(score)
        except (TypeError, ValueError):
            continue
        severity = (data.get('baseSeverity') or m.get('baseSeverity') or '').lower() or None
        return {'score': score, 'severity': severity, 'vector': _text(data.get('vectorString'), 120) or None,
                'cvss_version': str(data.get('version') or key[len('cvssMetricV'):])}
    return {'score': None, 'severity': None, 'vector': None, 'cvss_version': None}


def parse_response(payload):
    """NVD JSON -> (cves, total). Beklenmeyen alanlar sessizce atlanır."""
    if not isinstance(payload, dict):
        raise LookupError_('NVD yanıtı anlaşılamadı')
    out = []
    for item in payload.get('vulnerabilities') or []:
        cve = (item or {}).get('cve') or {}
        cve_id = str(cve.get('id') or '')
        if not _CVE_ID_RE.match(cve_id):
            continue
        if str(cve.get('vulnStatus') or '').lower() == 'rejected':
            continue
        desc = next((d.get('value') for d in cve.get('descriptions') or [] if (d or {}).get('lang') == 'en'), '')
        cwes = []
        for w in cve.get('weaknesses') or []:
            for d in (w or {}).get('description') or []:
                v = str((d or {}).get('value') or '')
                if re.match(r'^CWE-\d{1,5}$', v) and v not in cwes:
                    cwes.append(v)
        metric = _best_metric(cve.get('metrics') or {})
        out.append(dict(metric, id=cve_id, summary=_text(desc, SUMMARY_MAX),
                        published=str(cve.get('published') or '')[:10] or None,
                        kev=bool(cve.get('cisaExploitAdd')),
                        cwes=cwes[:3], url='https://nvd.nist.gov/vuln/detail/' + cve_id))
    try:
        total = int(payload.get('totalResults'))
    except (TypeError, ValueError):
        total = len(out)
    return out, total


def sort_cves(cves):
    return sorted(cves, key=lambda c: (not c.get('kev'), -(c.get('score') or 0), c.get('id')), reverse=False)


def _throttle(has_key):
    interval = MIN_INTERVAL_WITH_KEY if has_key else MIN_INTERVAL_NO_KEY
    wait = _last_request[0] + interval - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_request[0] = time.monotonic()


def fetch_cpe(cpe, api_key=None):
    """Tek CPE için NVD sorgusu (ağ). Dönüş: (cves, total)."""
    headers = {'User-Agent': USER_AGENT}
    if api_key:
        headers['apiKey'] = api_key
    # `isVulnerable` değer ALMAYAN bir parametredir (NVD belgesi); bu yüzden
    # sorgu dizesi elle kurulur (requests `isVulnerable=` gönderirdi).
    url = '%s?cpeName=%s&isVulnerable&resultsPerPage=%d' % (NVD_URL, quote(cpe, safe=':*'), RESULTS_PER_PAGE)
    with _lock:
        _throttle(bool(api_key))
        try:
            resp = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
        except requests.RequestException as e:
            raise LookupError_('NVD\'ye ulaşılamadı: %s' % e.__class__.__name__) from e
    if resp.status_code == 404:
        return [], 0          # NVD bu CPE'yi tanımıyor
    if resp.status_code in (403, 429, 503):
        raise LookupError_('NVD şu an isteği kabul etmedi (HTTP %d); biraz sonra tekrar deneyin. '
                           'NVD_API_KEY tanımlamak hız sınırını artırır.' % resp.status_code)
    if resp.status_code != 200:
        raise LookupError_('NVD hata döndürdü (HTTP %d)' % resp.status_code)
    try:
        payload = resp.json()
    except ValueError as e:
        raise LookupError_('NVD yanıtı anlaşılamadı') from e
    return parse_response(payload)


def lookup(name, version, cache_get=None, cache_put=None, api_key=None, fetch=None, cached_only=False):
    """Bir teknoloji+sürüm için bilinen açıklar.

    cache_get(cpe) -> {'cves': [...], 'total': int, 'fetched_at': epoch} | None
    cache_put(cpe, cves, total)
    cached_only=True ise ağ isteği yapılmaz (önbellekte yoksa 'cached': False döner).
    """
    fetch = fetch or fetch_cpe     # çağrı anında çözülür (testlerde yamalanabilir)
    clean, backport = normalize_version(version)
    result = {'name': name, 'version': version, 'version_used': clean, 'backport_possible': backport,
              'supported': is_supported(name), 'cpes': [], 'cves': [], 'total': 0, 'truncated': False,
              'cached': True, 'source': 'NVD'}
    cpes = cpe_names(name, version)
    result['cpes'] = cpes
    if not cpes:
        return result
    merged = {}
    now = time.time()
    for cpe in cpes:
        entry = cache_get(cpe) if cache_get else None
        if entry and now - entry.get('fetched_at', 0) < CACHE_TTL_SECONDS:
            cves, total = entry['cves'], entry['total']
        elif cached_only:
            result['cached'] = False
            continue
        else:
            cves, total = fetch(cpe, api_key)
            if cache_put:
                cache_put(cpe, cves, total)
            result['cached'] = False
        if total > len(cves):
            result['truncated'] = True
        for c in cves:
            merged.setdefault(c['id'], c)
    result['cves'] = sort_cves(list(merged.values()))
    result['total'] = len(merged)
    return result


def api_key_from_env():
    return (os.environ.get('NVD_API_KEY') or '').strip() or None


# ------------------------------------------------------------------ bulgu taslağı

def finding_draft(host, name, version, source, lookup_result, lang='tr'):
    """Sürüm ifşası / bilinen açıklı bileşen için Finding alanları (taslak)."""
    tr = lang != 'en'
    label = ('%s %s' % (name, version)).strip()
    cves = (lookup_result or {}).get('cves') or []
    looked_up = bool(lookup_result and lookup_result.get('cpes') and lookup_result.get('cached'))
    is_server = product_key(name) in WEB_SERVERS
    test_id = 'WSTG-INFO-02' if is_server else 'WSTG-INFO-08'
    where = {'Server': '`Server` başlığı' if tr else 'the `Server` header',
             'X-Powered-By': '`X-Powered-By` başlığı' if tr else 'the `X-Powered-By` header',
             'meta generator': 'sayfadaki `generator` meta etiketi' if tr else 'the page\'s `generator` meta tag',
             }.get(source or '', ('sunucu yanıtı' if tr else 'the server response'))
    if source and source.startswith('X-') and source not in ('X-Powered-By',):
        where = ('`%s` başlığı' if tr else 'the `%s` header') % source

    if cves:
        top = cves[:10]
        kev = [c['id'] for c in cves if c.get('kev')]
        worst = max((c.get('score') or 0) for c in cves)
        title = ('Bilinen açıkları olan bileşen: %s (%s)' if tr else 'Component with known vulnerabilities: %s (%s)') % (label, host)
        lines = [c['id'] + (' (CVSS %s)' % c['score'] if c.get('score') is not None else '') +
                 (' [CISA KEV]' if c.get('kev') else '') for c in top]
        if tr:
            description = (
                f"{host} üzerinde {where} {label} sürümünü açıkça gösteriyor. NVD'de bu sürümü etkileyen "
                f"{len(cves)} bilinen açık kayıtlı (en yüksek CVSS: {worst})."
                + (f" Bunlardan {len(kev)} tanesi CISA'nın aktif olarak istismar edilen açıklar listesinde (KEV)." if kev else '')
                + "\n\nÖne çıkanlar:\n- " + '\n- '.join(lines)
                + "\n\nNot: Sürüm yanıt başlığından okunmuştur. Dağıtım paketleri güvenlik yamalarını sürüm numarasını "
                  "değiştirmeden ekleyebilir; her açığın bu sistemde gerçekten bulunduğu doğrulanmalı, önem derecesi "
                  "buna göre güncellenmelidir.")
            impact = ("Saldırgan sürüm bilgisini kullanarak hazır istismar kodu bulunan açıkları hedefleyebilir. "
                      "Doğrulanan açığa göre etki hizmet kesintisinden uzaktan kod çalıştırmaya kadar değişebilir.")
            remediation = (f"{name} bileşenini üreticinin desteklediği güncel sürüme yükseltin ya da ilgili güvenlik "
                           "yamalarını uygulayın. Ayrıca sürüm bilgisini yanıtlardan kaldırın (ör. nginx: "
                           "`server_tokens off;`, Apache: `ServerTokens Prod` ve `ServerSignature Off`, PHP: `expose_php = Off`).")
        else:
            description = (
                f"On {host}, {where} discloses version {label}. NVD lists {len(cves)} known vulnerabilities "
                f"affecting this version (highest CVSS: {worst})."
                + (f" {len(kev)} of them are in CISA's Known Exploited Vulnerabilities catalog." if kev else '')
                + "\n\nNotable:\n- " + '\n- '.join(lines)
                + "\n\nNote: the version was read from the response. Distribution packages can ship security patches "
                  "without changing the version number; confirm each issue on this system and adjust the severity.")
            impact = ("An attacker can use the version to target vulnerabilities with public exploits. Depending on the "
                      "confirmed issue, the impact ranges from denial of service to remote code execution.")
            remediation = (f"Upgrade {name} to a supported release or apply the vendor's security patches. Also remove "
                           "the version from responses (e.g. nginx: `server_tokens off;`, Apache: `ServerTokens Prod` and "
                           "`ServerSignature Off`, PHP: `expose_php = Off`).")
        severity = 'medium'
        cwe = 'CWE-1104'
        owasp = 'A06:2021-Vulnerable and Outdated Components'
        references = '\n'.join(c['url'] for c in top)
    else:
        title = ('Sürüm bilgisi ifşası: %s (%s)' if tr else 'Version disclosure: %s (%s)') % (label, host)
        if tr:
            description = (f"{host} üzerinde {where} kullanılan yazılımı ve sürümünü ({label}) açıkça gösteriyor."
                           + ("" if looked_up else " Bu sürüm için bilinen açık sorgusu yapılmadı.")
                           + (" NVD'de bu sürümü etkileyen bilinen açık bulunamadı." if looked_up else ''))
            impact = ("Sürüm bilgisi, saldırganın o sürüme özgü açıkları ve hazır istismar kodlarını aramasını "
                      "kolaylaştırır; tek başına doğrudan bir risk oluşturmaz.")
            remediation = ("Sürüm bilgisini yanıtlardan kaldırın (ör. nginx: `server_tokens off;`, Apache: "
                           "`ServerTokens Prod` ve `ServerSignature Off`, PHP: `expose_php = Off`, WordPress: generator "
                           "etiketini kaldırın) ve bileşeni güncel tutun.")
        else:
            description = (f"On {host}, {where} discloses the software and its version ({label})."
                           + ("" if looked_up else " Known vulnerabilities were not looked up for this version.")
                           + (" NVD lists no known vulnerabilities for this version." if looked_up else ''))
            impact = ("The version helps an attacker look for version-specific vulnerabilities and public exploits; "
                      "on its own it is not a direct risk.")
            remediation = ("Remove the version from responses (e.g. nginx: `server_tokens off;`, Apache: `ServerTokens Prod` "
                           "and `ServerSignature Off`, PHP: `expose_php = Off`, WordPress: remove the generator tag) and "
                           "keep the component up to date.")
        severity = 'info'
        cwe = 'CWE-200'
        owasp = 'A05:2021-Security Misconfiguration'
        references = 'https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/'

    if source in ('Server', 'X-Powered-By') or (source or '').startswith('X-'):
        steps = (f"1. curl -sI https://{host}/ | grep -i '{source}'\n2. " +
                 (f"Yanıtta \"{label}\" görülür." if tr else f"The response shows \"{label}\"."))
    elif source == 'meta generator':
        steps = (f"1. curl -s https://{host}/ | grep -i 'generator'\n2. " +
                 (f"Sayfa kaynağında \"{label}\" görülür." if tr else f"The page source shows \"{label}\"."))
    else:
        steps = (f"1. https://{host}/ adresini açın ve yanıtı inceleyin.\n2. \"{label}\" ifadesini arayın." if tr else
                 f"1. Open https://{host}/ and inspect the response.\n2. Look for \"{label}\".")

    return {
        'title': title[:300], 'severity': severity, 'test_id': test_id, 'cwe': cwe, 'owasp_category': owasp,
        'endpoint': ('https://%s/' % host)[:300], 'description': description, 'impact': impact,
        'remediation': remediation, 'steps_to_reproduce': steps, 'references': references,
    }
