"""Recon: sürüm tespiti, yönlendirme SSRF koruması ve alt alan adı taraması
(yalnızca kapsamdakilere). Hiçbir test gerçek ağa çıkmaz."""
import os
import socket
import sys
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

sys.path.insert(0, '.')
os.environ['FLASK_ENV'] = 'development'

import pytest

import app as app_module
import recon
import scope_match
from models import ReconRun


def labels(headers=None, body='', cookies=()):
    return recon.tech_labels(recon.fingerprint_tech(headers or {}, body, cookies))


@pytest.mark.parametrize('headers,body,cookies,expected', [
    ({'Server': 'nginx/1.18.0 (Ubuntu)', 'X-Powered-By': 'PHP/8.1.2-1ubuntu2.14'}, '', (),
     ['nginx 1.18.0', 'PHP 8.1.2-1ubuntu2.14', 'Ubuntu']),
    ({'Server': 'Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f'}, '', (), ['Apache 2.4.41', 'OpenSSL 1.1.1f', 'Ubuntu']),
    ({'Server': 'Microsoft-IIS/10.0', 'X-AspNet-Version': '4.0.30319', 'X-Powered-By': 'ASP.NET'}, '', (),
     ['ASP.NET 4.0.30319', 'IIS 10.0']),
    ({'Server': 'cloudflare'}, '<meta name="generator" content="WordPress 6.4.2">', (), ['Cloudflare', 'WordPress 6.4.2']),
    ({}, '<script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>'
         '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">'
         '<app-root ng-version="16.2.0">', (), ['Angular 16.2.0', 'Bootstrap 5.3.0', 'jQuery 3.6.0']),
    ({'Server': 'Apache-Coyote/1.1'}, '', ('JSESSIONID',), ['Apache Tomcat', 'Java']),
    ({'Server': 'gunicorn'}, '<script id="__NEXT_DATA__"></script>', ('csrftoken',), ['Django', 'Gunicorn', 'Next.js']),
    ({}, '<meta content="Drupal 10 (https://www.drupal.org)" name="Generator">', (), ['Drupal 10']),
    # Sayfa metnindeki sıradan kelimeler teknoloji sayılmaz
    ({}, '<p>We love react, angular brackets, django unchained and apache helicopters.</p>', (), []),
])
def test_fingerprint_with_versions(headers, body, cookies, expected):
    assert labels(headers, body, cookies) == expected


def test_fingerprint_rejects_odd_values():
    out = recon.fingerprint_tech({'Server': 'nginx/<script>alert(1)</script>', 'X-Powered-By': 'Evil<b>/1.0'}, '', ())
    assert out == [{'name': 'nginx', 'version': None, 'source': 'Server'}]   # HTML içeren değerler atılır
    assert recon.fingerprint_tech({}, None, None) == []


# ------------------------------------------------------------------ ağ sahteleri

PUBLIC = {'example.com': '93.184.216.34', 'a.example.com': '93.184.216.35', 'b.example.com': '93.184.216.36',
          'c.example.com': '93.184.216.37', 'other.org': '93.184.216.40'}
PRIVATE = {'internal.example.com': '10.0.0.5', 'meta.example.com': '169.254.169.254'}


def fake_getaddrinfo(host, *args, **kwargs):
    ip = PUBLIC.get(host) or PRIVATE.get(host)
    if host.startswith('s') and host.endswith('.example.com') and host[1:-12].isdigit():
        ip = '93.184.217.%d' % int(host[1:-12])
    if not ip:
        raise socket.gaierror('nx')
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0))]


def response(status=200, headers=None, text='', cookies=None):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    r.text = text
    r.cookies = cookies or {}
    r.ok = status < 400
    return r


@pytest.fixture
def net():
    calls = []
    routes = {}

    def fake_get(url, **kwargs):
        calls.append(url)
        assert kwargs.get('allow_redirects') is False, 'yönlendirmeler elle izlenmeli'
        host = urlparse(url).hostname
        if host == 'crt.sh':
            return response(200, {}, '[]')
        handler = routes.get(host)
        return handler(url) if handler else response(404)

    with patch('recon.socket.getaddrinfo', side_effect=fake_getaddrinfo), \
         patch('recon.requests.get', side_effect=fake_get) as getter:
        getter.calls, getter.routes = calls, routes
        yield getter


def test_redirect_to_private_address_is_not_followed(net):
    net.routes['example.com'] = lambda url: response(302, {'Location': 'http://meta.example.com/latest/meta-data'})
    assert recon.fetch('https://example.com') is None
    assert not any('meta.example.com' in u for u in net.calls)


def test_redirect_to_public_address_is_followed_with_limit(net):
    net.routes['example.com'] = lambda url: response(301, {'Location': 'https://a.example.com/home'})
    net.routes['a.example.com'] = lambda url: response(200, {'Server': 'nginx/1.25.3'}, 'ok')
    assert recon.fetch('https://example.com').status_code == 200
    net.routes['b.example.com'] = lambda url: response(302, {'Location': '/again'})
    assert recon.fetch('https://b.example.com') is None
    assert sum('b.example.com' in u for u in net.calls) == recon.MAX_REDIRECTS + 1
    net.routes['c.example.com'] = lambda url: response(302, {'Location': 'file:///etc/passwd'})
    assert recon.fetch('https://c.example.com') is None


def _discover(net, subs, allowed):
    net.routes['example.com'] = lambda url: response(200, {'Server': 'nginx/1.18.0'}, '<a href="/login">x</a>')
    net.routes['a.example.com'] = lambda url: response(200, {'Server': 'Apache/2.4.58', 'X-Powered-By': 'PHP/8.2.12'})
    net.routes['b.example.com'] = lambda url: response(200, {'Server': 'Microsoft-IIS/10.0'})
    with patch('recon.discover_subdomains', return_value=['example.com'] + subs):
        return recon.run_discovery('example.com', host_allowed=allowed)


def test_only_in_scope_subdomains_are_requested(net):
    result = _discover(net, ['a.example.com', 'b.example.com', 'internal.example.com'], lambda h: h == 'a.example.com')
    hosts = {h['host']: h for h in result['hosts']}
    assert result['technologies'] == ['nginx 1.18.0']
    assert hosts['example.com']['scope'] == 'target'
    assert hosts['a.example.com']['status'] == 'ok' and hosts['a.example.com']['technologies'] == ['Apache 2.4.58', 'PHP 8.2.12']
    assert hosts['b.example.com']['status'] == 'skipped_scope' and hosts['b.example.com']['technologies'] == []
    assert 'internal.example.com' not in hosts                       # özel IP: listeye bile girmez
    requested = {urlparse(u).hostname for u in net.calls}
    assert 'b.example.com' not in requested and 'internal.example.com' not in requested
    assert sorted(result['subdomains']) == ['a.example.com', 'b.example.com', 'example.com']


def test_no_project_means_no_subdomain_requests(net):
    result = _discover(net, ['a.example.com', 'b.example.com'], None)
    assert {h['status'] for h in result['hosts'][1:]} == {'skipped_no_project'}
    assert {urlparse(u).hostname for u in net.calls} <= {'crt.sh', 'example.com'}


def test_subdomain_requests_are_capped(net):
    subs = ['s%d.example.com' % i for i in range(1, 15)]
    result = _discover(net, subs, lambda h: True)
    statuses = [h['status'] for h in result['hosts'][1:]]
    assert statuses.count('skipped_limit') == len(subs) - recon.MAX_HOST_FINGERPRINTS
    scanned = {urlparse(u).hostname for u in net.calls if urlparse(u).hostname.startswith('s')}
    assert len(scanned) == recon.MAX_HOST_FINGERPRINTS


# ------------------------------------------------------------------ kapsam

@pytest.mark.parametrize('host,items,expected', [
    ('a.example.com', [], 'undefined'),
    ('a.example.com', [{'type': 'domain', 'value': 'example.com', 'in_scope': True}], 'unknown'),
    ('a.example.com', [{'type': 'domain', 'value': '*.example.com', 'in_scope': True}], 'in'),
    ('example.com', [{'type': 'domain', 'value': '*.example.com', 'in_scope': True}], 'unknown'),
    ('admin.example.com', [{'type': 'domain', 'value': '*.example.com', 'in_scope': True},
                           {'type': 'subdomain', 'value': 'admin.example.com', 'in_scope': False}], 'out'),
    ('API.Example.com.', [{'type': 'subdomain', 'value': 'api.example.com', 'in_scope': True}], 'in'),
    ('10.1.2.3', [{'type': 'cidr', 'value': '10.1.0.0/16', 'in_scope': True}], 'in'),
    ('a.badexample.com', [{'type': 'domain', 'value': '*.example.com', 'in_scope': True}], 'unknown'),
])
def test_scope_status(host, items, expected):
    assert scope_match.scope_status(host, items) == expected


@pytest.fixture
def client():
    app_module.app.config['TESTING'] = True
    return app_module.app.test_client()


def test_route_passes_project_scope_and_stores_hosts(client):
    pid = client.post('/api/projects', json={'name': 'Recon kapsam'}).get_json()['id']
    client.post(f'/api/projects/{pid}/scope', json={'type': 'domain', 'value': '*.example.com', 'in_scope': True})
    client.post(f'/api/projects/{pid}/scope', json={'type': 'subdomain', 'value': 'b.example.com', 'in_scope': False})
    seen = {}

    def fake_discovery(target, host_allowed=None):
        seen['a'] = host_allowed('a.example.com')
        seen['b'] = host_allowed('b.example.com')
        seen['other'] = host_allowed('other.org')
        return {'target': 'example.com', 'baseUrl': 'https://example.com', 'subdomains': ['a.example.com'],
                'technologies': ['nginx 1.18.0'], 'endpoints': [], 'apis': [], 'interestingPaths': [], 'forms': [],
                'cookiesPresent': False, 'suggestions': {},
                'hosts': [{'host': 'a.example.com', 'scope': 'in', 'status': 'ok', 'technologies': ['Apache 2.4.58']}]}

    with patch('recon.run_discovery', side_effect=fake_discovery):
        r = client.post('/api/recon', json={'target': 'example.com', 'confirm_authorized': True, 'project_id': pid})
    assert r.status_code == 200
    assert seen == {'a': True, 'b': False, 'other': False}
    run = client.get(f'/api/projects/{pid}/recon/latest').get_json()['run']
    assert run['technologies'] == ['nginx 1.18.0'] and run['hosts'][0]['technologies'] == ['Apache 2.4.58']


def test_route_without_project_scans_no_subdomains(client):
    with patch('recon.run_discovery', return_value={'target': 'x', 'hosts': []}) as scan:
        client.post('/api/recon', json={'target': 'example.com', 'confirm_authorized': True})
    assert scan.call_args.kwargs['host_allowed'] is None
    assert client.post('/api/recon', json={'target': 'example.com'}).status_code == 400   # onay hâlâ şart
