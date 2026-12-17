"""
Bilinen açık (NVD) sorgusu ve sürüm ifşası bulgu taslağı.
Hiçbir test gerçek ağa çıkmaz; NVD yanıtı API 2.0 şemasındaki alanlarla taklit edilir.
"""
import json
import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, '.')
os.environ['FLASK_ENV'] = 'development'

import pytest

import app as app_module
import vuln_lookup
from models import db, ReconRun, VulnLookupCache


def nvd_item(cve_id, score=None, severity=None, kev=False, status='Analyzed', v2_only=False, cwe='CWE-787'):
    metrics = {}
    if score is not None and not v2_only:
        metrics['cvssMetricV31'] = [
            {'source': 'other@example.org', 'type': 'Secondary',
             'cvssData': {'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'baseScore': 1.0, 'baseSeverity': 'LOW'}},
            {'source': 'nvd@nist.gov', 'type': 'Primary',
             'cvssData': {'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'baseScore': score, 'baseSeverity': severity}}]
    if v2_only:
        metrics['cvssMetricV2'] = [{'source': 'nvd@nist.gov', 'type': 'Primary', 'baseSeverity': 'MEDIUM',
                                    'cvssData': {'version': '2.0', 'vectorString': 'AV:N/AC:L/Au:N/C:P/I:P/A:P', 'baseScore': 6.8}}]
    cve = {'id': cve_id, 'published': '2021-06-01T14:15:08.087', 'vulnStatus': status,
           'descriptions': [{'lang': 'es', 'value': 'Descripción'}, {'lang': 'en', 'value': 'A  1-byte memory overwrite in the resolver.'}],
           'metrics': metrics, 'weaknesses': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'description': [{'lang': 'en', 'value': cwe}]}],
           'references': [{'url': 'https://example.org/advisory'}]}
    if kev:
        cve.update({'cisaExploitAdd': '2022-01-10', 'cisaVulnerabilityName': 'Example KEV'})
    return {'cve': cve}


def nvd_payload(items, total=None):
    return {'resultsPerPage': len(items), 'startIndex': 0, 'totalResults': len(items) if total is None else total,
            'format': 'NVD_CVE', 'version': '2.0', 'vulnerabilities': items}


def test_versions_and_cpes():
    assert vuln_lookup.normalize_version('8.1.2-1ubuntu2.14') == ('8.1.2', True)
    assert vuln_lookup.normalize_version('2.4.41') == ('2.4.41', False)
    assert vuln_lookup.normalize_version('1.1.1f') == ('1.1.1f', False)
    assert vuln_lookup.normalize_version('') == (None, False)
    assert vuln_lookup.cpe_names('nginx', '1.18.0') == [
        'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*', 'cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*']
    assert vuln_lookup.cpe_names('Apache', '2.4.41') == ['cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*']
    assert vuln_lookup.cpe_names('Ubuntu', '22.04') == []
    assert vuln_lookup.cpe_names('Apache Tomcat', '') == []


def test_parse_response_picks_primary_metric_and_skips_rejected():
    cves, total = vuln_lookup.parse_response(nvd_payload([
        nvd_item('CVE-2021-23017', 7.7, 'HIGH', kev=False),
        nvd_item('CVE-2019-0001', v2_only=True),
        nvd_item('CVE-2020-9999', 9.8, 'CRITICAL', status='Rejected'),
        {'cve': {'id': '<script>'}},
        nvd_item('CVE-2022-41741', 9.8, 'CRITICAL', kev=True),
    ], total=7))
    assert total == 7
    by_id = {c['id']: c for c in cves}
    assert set(by_id) == {'CVE-2021-23017', 'CVE-2019-0001', 'CVE-2022-41741'}
    c = by_id['CVE-2021-23017']
    assert (c['score'], c['severity'], c['cvss_version']) == (7.7, 'high', '3.1')
    assert c['vector'].endswith('C:H/I:H/A:H') and c['summary'] == 'A 1-byte memory overwrite in the resolver.'
    assert c['cwes'] == ['CWE-787'] and c['url'] == 'https://nvd.nist.gov/vuln/detail/CVE-2021-23017'
    assert (by_id['CVE-2019-0001']['score'], by_id['CVE-2019-0001']['severity']) == (6.8, 'medium')
    assert by_id['CVE-2022-41741']['kev'] is True
    ordered = [x['id'] for x in vuln_lookup.sort_cves(cves)]
    assert ordered == ['CVE-2022-41741', 'CVE-2021-23017', 'CVE-2019-0001']     # KEV önce, sonra puan
    with pytest.raises(vuln_lookup.LookupError_):
        vuln_lookup.parse_response(['not', 'a', 'dict'])


def test_lookup_merges_cpes_and_uses_cache():
    store = {}
    calls = []

    def fake_fetch(cpe, key):
        calls.append(cpe)
        if ':f5:' in cpe:
            return vuln_lookup.parse_response(nvd_payload([nvd_item('CVE-2021-23017', 7.7, 'HIGH')]))
        return vuln_lookup.parse_response(nvd_payload([nvd_item('CVE-2021-23017', 7.7, 'HIGH'),
                                                       nvd_item('CVE-2019-9511', 7.5, 'HIGH')], total=300))

    put = lambda cpe, cves, total: store.__setitem__(cpe, {'cves': cves, 'total': total, 'fetched_at': 10 ** 10})
    r1 = vuln_lookup.lookup('nginx', '1.18.0', cache_get=store.get, cache_put=put, fetch=fake_fetch)
    assert [c['id'] for c in r1['cves']] == ['CVE-2021-23017', 'CVE-2019-9511']
    assert r1['total'] == 2 and r1['truncated'] and not r1['cached'] and len(calls) == 2
    r2 = vuln_lookup.lookup('nginx', '1.18.0', cache_get=store.get, cache_put=put, fetch=fake_fetch)
    assert r2['cached'] and len(calls) == 2
    r3 = vuln_lookup.lookup('Ubuntu', '22.04', fetch=fake_fetch)
    assert not r3['supported'] and r3['cves'] == [] and len(calls) == 2
    r4 = vuln_lookup.lookup('PHP', '8.1.2', cache_get=lambda c: None, fetch=fake_fetch, cached_only=True)
    assert r4['cached'] is False and r4['cves'] == [] and len(calls) == 2


def test_fetch_builds_nvd_url_and_maps_errors():
    ok = MagicMock(status_code=200)
    ok.json.return_value = nvd_payload([nvd_item('CVE-2021-23017', 7.7, 'HIGH')])
    with patch('vuln_lookup.requests.get', return_value=ok) as get, patch('vuln_lookup._throttle'):
        cves, total = vuln_lookup.fetch_cpe('cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*', api_key='k123')
    url = get.call_args.args[0]
    assert url.startswith('https://services.nvd.nist.gov/rest/json/cves/2.0?')
    assert 'cpeName=cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*' in url and '&isVulnerable&' in url
    assert get.call_args.kwargs['headers']['apiKey'] == 'k123' and total == 1
    for status in (403, 429, 503, 500):
        with patch('vuln_lookup.requests.get', return_value=MagicMock(status_code=status)), patch('vuln_lookup._throttle'):
            with pytest.raises(vuln_lookup.LookupError_):
                vuln_lookup.fetch_cpe('cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*')
    with patch('vuln_lookup.requests.get', return_value=MagicMock(status_code=404)), patch('vuln_lookup._throttle'):
        assert vuln_lookup.fetch_cpe('cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*') == ([], 0)


def test_finding_drafts():
    plain = vuln_lookup.finding_draft('acme.test', 'nginx', '1.18.0', 'Server', None, 'tr')
    assert plain['title'] == 'Sürüm bilgisi ifşası: nginx 1.18.0 (acme.test)'
    assert (plain['severity'], plain['test_id'], plain['cwe']) == ('info', 'WSTG-INFO-02', 'CWE-200')
    assert "curl -sI https://acme.test/ | grep -i 'Server'" in plain['steps_to_reproduce']
    assert 'server_tokens off' in plain['remediation']
    res = {'cpes': ['x'], 'cached': True, 'cves': vuln_lookup.sort_cves(vuln_lookup.parse_response(nvd_payload(
        [nvd_item('CVE-2021-23017', 7.7, 'HIGH'), nvd_item('CVE-2022-41741', 9.8, 'CRITICAL', kev=True)]))[0])}
    vuln = vuln_lookup.finding_draft('acme.test', 'nginx', '1.18.0', 'Server', res, 'en')
    assert vuln['title'] == 'Component with known vulnerabilities: nginx 1.18.0 (acme.test)'
    assert (vuln['severity'], vuln['cwe']) == ('medium', 'CWE-1104')
    assert 'CVE-2022-41741 (CVSS 9.8) [CISA KEV]' in vuln['description'] and 'highest CVSS: 9.8' in vuln['description']
    assert vuln['references'].splitlines()[0] == 'https://nvd.nist.gov/vuln/detail/CVE-2022-41741'
    wp = vuln_lookup.finding_draft('blog.acme.test', 'WordPress', '6.4.2', 'meta generator', None, 'tr')
    assert wp['test_id'] == 'WSTG-INFO-08' and "grep -i 'generator'" in wp['steps_to_reproduce']


# ------------------------------------------------------------------ routes

@pytest.fixture
def client():
    app_module.app.config['TESTING'] = True
    return app_module.app.test_client()


@pytest.fixture
def project(client):
    pid = client.post('/api/projects', json={'name': 'NVD testi'}).get_json()['id']
    hosts = [{'host': 'acme.test', 'scope': 'target', 'status': 'ok', 'technologies': ['nginx 1.18.0'],
              'technologyDetails': [{'name': 'nginx', 'version': '1.18.0', 'source': 'Server'},
                                    {'name': 'PHP', 'version': '8.1.2-1ubuntu2.14', 'source': 'X-Powered-By'}]},
             {'host': 'blog.acme.test', 'scope': 'in', 'status': 'ok', 'technologies': ['WordPress 6.4.2'],
              'technologyDetails': [{'name': 'WordPress', 'version': '6.4.2', 'source': 'meta generator'}]}]
    with app_module.app.app_context():
        db.session.add(ReconRun(project_id=pid, target='acme.test', hosts=json.dumps(hosts), technologies='[]'))
        VulnLookupCache.query.delete()
        db.session.commit()
    return pid


def test_lookup_route_validates_and_caches(client, project):
    assert client.post('/api/vulns/lookup', json={'name': '<script>', 'version': '1'}).status_code == 400
    assert client.post('/api/vulns/lookup', json={'name': 'nginx', 'version': '1.0; rm -rf'}).status_code == 400
    assert client.post('/api/vulns/lookup', json={'name': 'nginx'}).status_code == 400

    payload = vuln_lookup.parse_response(nvd_payload([nvd_item('CVE-2021-23017', 7.7, 'HIGH')]))
    with patch('vuln_lookup.fetch_cpe', return_value=payload) as fetch:
        r = client.post('/api/vulns/lookup', json={'name': 'nginx', 'version': '1.18.0'})
        assert r.status_code == 200 and fetch.call_count == 2
        body = r.get_json()
        assert body['cves'][0]['id'] == 'CVE-2021-23017' and body['source'] == 'NVD'
        again = client.post('/api/vulns/lookup', json={'name': 'nginx', 'version': '1.18.0'}).get_json()
        assert fetch.call_count == 2 and again['cached'] is True
        # desteklenmeyen ürün: ağ isteği yok
        r = client.post('/api/vulns/lookup', json={'name': 'Cloudflare', 'version': '1.0'}).get_json()
        assert r['supported'] is False and fetch.call_count == 2
    with patch('vuln_lookup.fetch_cpe', side_effect=vuln_lookup.LookupError_('NVD şu an isteği kabul etmedi')):
        r = client.post('/api/vulns/lookup', json={'name': 'PHP', 'version': '8.1.2'})
    assert r.status_code == 502 and r.get_json()['code'] == 'nvd_unavailable'


def test_finding_from_technology(client, project):
    pid = project
    url = f'/api/projects/{pid}/findings/from-technology'
    # keşifte görülmeyen teknoloji/host reddedilir
    assert client.post(url, json={'host': 'acme.test', 'name': 'nginx', 'version': '9.9.9'}).status_code == 404
    assert client.post(url, json={'host': 'evil.test', 'name': 'nginx', 'version': '1.18.0'}).status_code == 404
    assert client.post(url, json={'host': 'acme.test/../x', 'name': 'nginx', 'version': '1.18.0'}).status_code == 400

    with patch('vuln_lookup.requests.get') as net:
        r = client.post(url, json={'host': 'acme.test', 'name': 'nginx', 'version': '1.18.0'})
        assert net.call_count == 0          # bulgu oluşturma ağa çıkmaz
    assert r.status_code == 201
    f = r.get_json()
    assert f['title'] == 'Sürüm bilgisi ifşası: nginx 1.18.0 (acme.test)' and f['severity'] == 'info'
    assert f['test_id'] == 'WSTG-INFO-02' and f['endpoint'] == 'https://acme.test/'
    dup = client.post(url, json={'host': 'acme.test', 'name': 'nginx', 'version': '1.18.0'})
    assert dup.status_code == 409 and dup.get_json()['finding']['id'] == f['id']

    # önbellekte NVD sonucu varsa "bilinen açıkları olan bileşen" taslağı
    cves, total = vuln_lookup.parse_response(nvd_payload([nvd_item('CVE-2023-1234', 9.8, 'CRITICAL', kev=True)]))
    with app_module.app.app_context():
        app_module._vuln_cache_put('cpe:2.3:a:wordpress:wordpress:6.4.2:*:*:*:*:*:*:*', cves, total)
    r = client.post(url, json={'host': 'blog.acme.test', 'name': 'WordPress', 'version': '6.4.2', 'lang': 'en'})
    assert r.status_code == 201
    f = r.get_json()
    assert f['title'] == 'Component with known vulnerabilities: WordPress 6.4.2 (blog.acme.test)'
    assert f['severity'] == 'medium' and 'CVE-2023-1234' in f['references'] and '[CISA KEV]' in f['description']
