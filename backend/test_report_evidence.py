"""
Bulgulara bağlı kanıtların Word / HTML / PDF raporlarına eklenmesi.

- Ekran görüntüleri yeniden kodlanır (EXIF taşınmaz, WEBP -> PNG, büyükler küçülür).
- HTTP kanıtında yalnızca redakte metin rapora girer; ham token/cookie asla.
- Reddedilen kanıt, görsel olmayan dosya ve 'executive' şablonu rapora kanıt eklemez.
- include_evidence=0 ile kanıtlar kapatılabilir.
"""
import io
import os
import sys
import zipfile
from datetime import datetime, timedelta
from types import SimpleNamespace

sys.path.insert(0, '.')
os.environ['FLASK_ENV'] = 'development'

import pytest
from PIL import Image

import app as app_module
import report_evidence
from conftest import TEST_UPLOAD_DIR
from models import db, Evidence

SECRET_TOKEN = 'eyJhbGciOiJIUzI1NiJ9.SUPERSECRETTOKEN'
SECRET_COOKIE = 'sessid=COOKIESECRET987'
RAW_REQUEST = f'GET /api/admin/users HTTP/1.1\nHost: acme.test\nAuthorization: Bearer {SECRET_TOKEN}\nCookie: {SECRET_COOKIE}\n'
RAW_RESPONSE = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n[{"id":1,"role":"admin"}]'


def image_bytes(fmt='PNG', size=(40, 30), color=(200, 30, 30), exif=False):
    img = Image.new('RGB', size, color)
    buf = io.BytesIO()
    kwargs = {}
    if exif:
        ex = Image.Exif()
        ex[0x010F] = 'SecretCameraMaker'      # Make
        ex[0x0131] = 'GPS-LEAK-SOFTWARE'       # Software
        kwargs['exif'] = ex.tobytes()
    img.save(buf, fmt, **kwargs)
    return buf.getvalue()


# ------------------------------------------------------------------ collect()

def _ev(tmp_path, i, data=None, **kw):
    name = f'f{i}.bin'
    if data is not None:
        (tmp_path / name).write_bytes(data)
    base = dict(id=i, linked_finding_id=1, review_status='manual', evidence_type='image', filename=f'shot{i}.png',
                stored_filename=name, http_request=None, http_response=None, http_request_redacted=None,
                http_response_redacted=None, created_at=datetime(2026, 12, 1) + timedelta(minutes=i))
    base.update(kw)
    return SimpleNamespace(**base)


def _collect(tmp_path, rows):
    return report_evidence.collect(rows, lambda ev: str(tmp_path / ev.stored_filename))


def test_images_are_reencoded_without_metadata(tmp_path):
    rows = [_ev(tmp_path, 1, image_bytes('JPEG', exif=True)),
            _ev(tmp_path, 2, image_bytes('WEBP')),
            _ev(tmp_path, 3, image_bytes('PNG', size=(4000, 1000)))]
    items = _collect(tmp_path, rows)[1]
    assert [it['kind'] for it in items] == ['image', 'image', 'image']
    jpeg, webp, big = items
    assert jpeg['mime'] == 'image/jpeg' and b'SecretCameraMaker' not in jpeg['data'] and b'GPS-LEAK' not in jpeg['data']
    assert webp['mime'] == 'image/png' and webp['data'].startswith(b'\x89PNG')
    assert (big['width'], big['height']) == (1600, 400)


def test_unreadable_rejected_and_unlinked_evidence(tmp_path):
    rows = [_ev(tmp_path, 1, b'<html><script>alert(1)</script></html>', filename='x.png'),
            _ev(tmp_path, 2, image_bytes(), review_status='rejected'),
            _ev(tmp_path, 3, image_bytes(), linked_finding_id=None),
            _ev(tmp_path, 4, None, filename='missing.png'),
            _ev(tmp_path, 5, b'\x89PNG\r\n\x1a\n' + b'\x00' * 40, filename='broken.png')]
    items = _collect(tmp_path, rows)
    assert list(items) == [1]
    assert [(it['kind'], it['filename']) for it in items[1]] == [
        ('unreadable', 'x.png'), ('unreadable', 'missing.png'), ('unreadable', 'broken.png')]


def test_huge_dimensions_are_not_decoded(tmp_path, monkeypatch):
    monkeypatch.setattr(report_evidence, 'MAX_PIXELS', 1000)
    items = _collect(tmp_path, [_ev(tmp_path, 1, image_bytes(size=(100, 100)))])[1]
    assert items[0]['kind'] == 'unreadable'


def test_image_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(report_evidence, 'MAX_IMAGES_PER_FINDING', 2)
    rows = [_ev(tmp_path, i, image_bytes()) for i in range(1, 6)]
    items = _collect(tmp_path, rows)[1]
    assert [it['kind'] for it in items] == ['image', 'image', 'skipped']
    assert items[-1]['count'] == 3


def test_http_evidence_uses_redacted_text_only(tmp_path):
    rows = [_ev(tmp_path, 1, None, evidence_type='http_transaction', http_request=RAW_REQUEST, http_response=RAW_RESPONSE),
            _ev(tmp_path, 2, None, evidence_type='http_transaction', http_request='A' * 9000, http_response='',
                http_request_redacted='B' * 9000, http_response_redacted='')]
    items = _collect(tmp_path, rows)[1]
    first, second = items
    assert SECRET_TOKEN not in first['request'] and 'COOKIESECRET' not in first['request']
    assert '[REDACTED]' in first['request'] and '"role":"admin"' in first['response']
    assert second['request'] == 'B' * report_evidence.HTTP_MAX_CHARS and second['request_truncated']
    for render in (report_evidence.render_html, report_evidence.render_pdf):
        out = render(items, 'tr')
        assert SECRET_TOKEN not in out and 'rapor için kısaltıldı' in out


def test_rendered_html_escapes_names_and_content(tmp_path):
    rows = [_ev(tmp_path, 1, image_bytes(), filename='<img src=x onerror=alert(1)>.png'),
            _ev(tmp_path, 2, None, evidence_type='http_transaction', http_request='<script>alert(2)</script>',
                http_response='', http_request_redacted='<script>alert(2)</script>', http_response_redacted='')]
    html = report_evidence.render_html(_collect(tmp_path, rows)[1], 'en')
    assert '<script>' not in html and '<img src=x' not in html
    assert '&lt;script&gt;' in html and 'data:image/png;base64,' in html and 'Screenshot 1' in html


def test_long_http_lines_are_wrapped_for_pdf():
    lines = report_evidence._wrap_lines('X' * 250 + '\nshort')
    assert [len(x) for x in lines] == [100, 100, 50, 5]


# ------------------------------------------------------------------ routes

@pytest.fixture
def client():
    app_module.app.config['TESTING'] = True
    return app_module.app.test_client()


@pytest.fixture
def seeded(client):
    pid = client.post('/api/projects', json={'name': 'Kanıtlı rapor'}).get_json()['id']
    fid = client.post(f'/api/projects/{pid}/findings', json={
        'title': 'IDOR on /api/admin/users', 'severity': 'high', 'description': 'Normal user lists all users.'}).get_json()['id']
    other = client.post(f'/api/projects/{pid}/findings', json={'title': 'Info leak', 'severity': 'low'}).get_json()['id']
    r = client.post(f'/api/projects/{pid}/evidence', content_type='multipart/form-data',
                    data={'file': (io.BytesIO(image_bytes('PNG', size=(320, 200))), 'idor-proof.png', 'image/png'),
                          'linked_finding_id': str(fid)})
    assert r.status_code in (200, 201), r.get_json()
    r = client.post(f'/api/projects/{pid}/evidence/http', json={
        'http_request': RAW_REQUEST, 'http_response': RAW_RESPONSE, 'linked_finding_id': fid})
    assert r.status_code in (200, 201), r.get_json()
    # bağlı olmayan kanıt rapora girmez
    client.post(f'/api/projects/{pid}/evidence', content_type='multipart/form-data',
                data={'file': (io.BytesIO(image_bytes(color=(0, 0, 255))), 'unlinked.png', 'image/png')})
    return pid, fid, other


def test_html_report_contains_linked_evidence(client, seeded):
    pid, fid, _ = seeded
    html = client.get(f'/api/projects/{pid}/reports/html').get_data(as_text=True)
    assert html.count('class="ev-section"') == 1
    assert 'idor-proof.png' in html and 'data:image/png;base64,' in html
    assert 'unlinked.png' not in html
    assert '[REDACTED]' in html and SECRET_TOKEN not in html and 'COOKIESECRET' not in html

    off = client.get(f'/api/projects/{pid}/reports/html?include_evidence=0').get_data(as_text=True)
    assert 'ev-section' not in off.split('</style>')[1] and 'idor-proof.png' not in off
    exe = client.get(f'/api/projects/{pid}/reports/html?template=executive').get_data(as_text=True)
    assert 'idor-proof.png' not in exe
    posted = client.post(f'/api/projects/{pid}/reports/html', json={'include_evidence': False}).get_data(as_text=True)
    assert 'idor-proof.png' not in posted


def test_pdf_report_embeds_image(client, seeded):
    pid, _, _ = seeded
    with_ev = client.get(f'/api/projects/{pid}/reports/pdf')
    without = client.get(f'/api/projects/{pid}/reports/pdf?include_evidence=0')
    assert with_ev.status_code == 200 and with_ev.data.startswith(b'%PDF')
    assert b'/Subtype /Image' in with_ev.data and b'/Subtype /Image' not in without.data
    assert SECRET_TOKEN.encode() not in with_ev.data


def test_word_reports_embed_evidence(client, seeded):
    pid, _, _ = seeded

    def media_and_text(url):
        r = client.get(url)
        assert r.status_code == 200
        z = zipfile.ZipFile(io.BytesIO(r.data))
        media = [n for n in z.namelist() if n.startswith('word/media/')]
        return media, z.read('word/document.xml').decode('utf-8')

    for kind in ('technical', 'developer'):
        media, xml = media_and_text(f'/api/projects/{pid}/reports/{kind}')
        assert len(media) == 1, kind
        assert 'idor-proof.png' in xml and '[REDACTED]' in xml and SECRET_TOKEN not in xml
    media, xml = media_and_text(f'/api/projects/{pid}/reports/executive')
    assert media == [] and 'idor-proof.png' not in xml
    media, _ = media_and_text(f'/api/projects/{pid}/reports/technical?include_evidence=false')
    assert media == []


def test_report_survives_missing_evidence_file(client, seeded):
    pid, _, _ = seeded
    folder = os.path.join(TEST_UPLOAD_DIR, 'evidence', pid)
    for name in os.listdir(folder):
        os.remove(os.path.join(folder, name))
    html = client.get(f'/api/projects/{pid}/reports/html').get_data(as_text=True)
    assert 'okunamadı' in html and 'idor-proof.png' in html
    assert client.get(f'/api/projects/{pid}/reports/pdf').status_code == 200
    assert client.get(f'/api/projects/{pid}/reports/technical').status_code == 200


def test_rejected_evidence_is_left_out(client, seeded):
    pid, _, _ = seeded
    with app_module.app.app_context():
        for ev in Evidence.query.filter_by(project_id=pid).all():
            ev.review_status = 'rejected'
        db.session.commit()
    html = client.get(f'/api/projects/{pid}/reports/html').get_data(as_text=True)
    assert 'idor-proof.png' not in html and '[REDACTED]' not in html
