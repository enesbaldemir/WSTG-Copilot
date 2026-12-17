"""
Raporlara kanıt ekleme.

Bulgular sayfasında bir bulguya bağlanmış kanıtlar (Evidence.linked_finding_id)
Word, HTML ve PDF raporlarında o bulgunun altına eklenir:

  * Ekran görüntüleri: diskteki dosya içeriğinden (magic bytes) yeniden
    doğrulanır, Pillow ile açılıp yeniden kodlanır. Böylece
      - EXIF/GPS gibi meta veriler rapora taşınmaz,
      - çok büyük görseller 1600 px'e küçültülür (rapor boyutu makul kalır),
      - WEBP/GIF, Word ve PDF'in açabildiği PNG'ye çevrilir,
      - bozuk ya da görsel olmayan dosyalar rapora girmez ("okunamadı" notu).
  * HTTP istek/yanıtları: HER ZAMAN redakte edilmiş metin kullanılır (ham
    metin rapora asla girmez). Eski kayıtlarda redakte metin yoksa burada
    redaction.redact ile üretilir. Çok uzun metinler kısaltılır.
  * "Reddedildi" olarak işaretlenmiş kanıtlar rapora girmez.

Bu modül veritabanına ya da Flask'a bağlı değildir: app.py kayıtları ve
dosya yolunu verir, burada yalnızca rapora girecek öğeler hazırlanır.
"""

import io
import os

import image_types
import redaction

try:  # Pillow, reportlab'in (xhtml2pdf) zorunlu bağımlılığıdır.
    from PIL import Image
except Exception:  # pragma: no cover
    Image = None

MAX_EDGE_PX = 1600                    # uzun kenar
MAX_PIXELS = 40_000_000               # açılmadan önce: decompression bomb koruması
MAX_FILE_BYTES = 10 * 1024 * 1024     # yükleme sınırıyla uyumlu
MAX_IMAGES_PER_FINDING = 12
MAX_TOTAL_IMAGE_BYTES = 40 * 1024 * 1024   # tüm rapor için (yeniden kodlanmış hâliyle)
HTTP_MAX_CHARS = 8000                 # istek ve yanıt için ayrı ayrı

LABELS = {
    'tr': {
        'heading': 'Kanıtlar',
        'image': 'Ekran görüntüsü',
        'http': 'HTTP isteği / yanıtı',
        'request': 'İstek',
        'response': 'Yanıt',
        'truncated': '… (rapor için kısaltıldı)',
        'unreadable': 'Bu kanıt görseli okunamadı ve rapora eklenmedi',
        'skipped': 'Rapor boyutunu sınırlamak için bu bulgunun diğer {n} görseli eklenmedi',
        'redacted_note': 'Parola, token ve cookie gibi değerler gizlenmiştir.',
    },
    'en': {
        'heading': 'Evidence',
        'image': 'Screenshot',
        'http': 'HTTP request / response',
        'request': 'Request',
        'response': 'Response',
        'truncated': '… (shortened for the report)',
        'unreadable': 'This evidence image could not be read and was not included',
        'skipped': '{n} more image(s) of this finding were left out to limit the report size',
        'redacted_note': 'Values such as passwords, tokens and cookies are masked.',
    },
}


def labels(lang):
    return LABELS['en' if lang == 'en' else 'tr']


def _clip(text):
    text = (text or '').replace('\r\n', '\n').replace('\r', '\n')
    if len(text) > HTTP_MAX_CHARS:
        return text[:HTTP_MAX_CHARS], True
    return text, False


def prepare_image(path):
    """Diskteki kanıt görselini rapora uygun hâle getirir.
    Dönüş: {'data': bytes, 'mime': 'image/png'|'image/jpeg', 'width', 'height'} ya da None."""
    if Image is None:
        return None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, 'rb') as fh:
            raw = fh.read()
    except OSError:
        return None
    kind = image_types.detect_image_type(raw[:image_types.SNIFF_BYTES])
    if not kind:
        return None
    try:
        img = Image.open(io.BytesIO(raw))
        w, h = img.size
        if w <= 0 or h <= 0 or w * h > MAX_PIXELS:
            return None
        img.seek(0)            # animasyonlu GIF/WEBP: ilk kare
        img.load()
        if kind == 'jpeg':
            img = img.convert('RGB')
            fmt, mime = 'JPEG', 'image/jpeg'
        else:
            img = img.convert('RGBA' if ('A' in img.getbands() or 'transparency' in img.info) else 'RGB')
            fmt, mime = 'PNG', 'image/png'
        if max(img.size) > MAX_EDGE_PX:
            img.thumbnail((MAX_EDGE_PX, MAX_EDGE_PX))
        out = io.BytesIO()
        # Meta veri (EXIF vb.) bilerek aktarılmaz.
        if fmt == 'JPEG':
            img.save(out, fmt, quality=88)
        else:
            img.save(out, fmt)
        return {'data': out.getvalue(), 'mime': mime, 'width': img.size[0], 'height': img.size[1]}
    except Exception:
        return None


def collect(evidence_rows, path_for):
    """evidence_rows: models.Evidence nesneleri (ya da aynı alanlara sahip
    nesneler). path_for(ev) -> diskteki dosya yolu.

    Dönüş: {finding_id: [öğe, ...]}; öğeler:
      {'kind': 'image', 'filename', 'data', 'mime', 'width', 'height'}
      {'kind': 'http', 'request', 'response', 'request_truncated', 'response_truncated'}
      {'kind': 'unreadable', 'filename'}
      {'kind': 'skipped', 'count'}
    """
    rows = [ev for ev in evidence_rows
            if getattr(ev, 'linked_finding_id', None) and (getattr(ev, 'review_status', None) or '') != 'rejected']
    rows.sort(key=lambda ev: (ev.linked_finding_id, getattr(ev, 'created_at', None) is None,
                              getattr(ev, 'created_at', None) or 0, ev.id))
    result = {}
    total_bytes = 0
    image_counts = {}
    for ev in rows:
        fid = ev.linked_finding_id
        items = result.setdefault(fid, [])
        if (ev.evidence_type or 'image') == 'http_transaction':
            req = ev.http_request_redacted if ev.http_request_redacted is not None else redaction.redact(ev.http_request or '')
            resp = ev.http_response_redacted if ev.http_response_redacted is not None else redaction.redact(ev.http_response or '')
            req, req_cut = _clip(req)
            resp, resp_cut = _clip(resp)
            if not req.strip() and not resp.strip():
                continue
            items.append({'kind': 'http', 'request': req, 'response': resp,
                          'request_truncated': req_cut, 'response_truncated': resp_cut})
            continue

        name = os.path.basename(ev.filename or '') or 'evidence'
        if image_counts.get(fid, 0) >= MAX_IMAGES_PER_FINDING or total_bytes >= MAX_TOTAL_IMAGE_BYTES:
            _count_skipped(items)
            continue
        img = prepare_image(path_for(ev))
        if not img:
            items.append({'kind': 'unreadable', 'filename': name})
            continue
        if total_bytes + len(img['data']) > MAX_TOTAL_IMAGE_BYTES:
            _count_skipped(items)
            continue
        total_bytes += len(img['data'])
        image_counts[fid] = image_counts.get(fid, 0) + 1
        items.append(dict(img, kind='image', filename=name))
    return {fid: items for fid, items in result.items() if items}


def _count_skipped(items):
    if items and items[-1]['kind'] == 'skipped':
        items[-1]['count'] += 1
    else:
        items.append({'kind': 'skipped', 'count': 1})


# ---------------------------------------------------------------- çıktılar

import base64
import html as _html
import textwrap

PDF_WRAP_CHARS = 100          # PDF'te uzun satırlar elle bölünür (reportlab kelime bölmez)
PDF_MAX_W_PT = 440.0          # A4, 1.8 cm kenar boşlukları, bulgu kutusu içi
PDF_MAX_H_PT = 560.0
DOCX_MAX_W_IN = 6.0
DOCX_MAX_H_IN = 7.5


def _esc(value):
    return _html.escape(str(value)) if value is not None else ''


def _data_uri(item):
    return 'data:%s;base64,%s' % (item['mime'], base64.b64encode(item['data']).decode('ascii'))


def _http_parts(item, lab):
    parts = []
    for key in ('request', 'response'):
        text = item.get(key) or ''
        if text.strip():
            parts.append((lab[key], text, item.get(key + '_truncated')))
    return parts


def render_html(items, lang):
    """HTML rapor için bulgunun kanıt bloğu (görseller data URI olarak gömülür)."""
    if not items:
        return ''
    lab = labels(lang)
    blocks = []
    n = 0
    for it in items:
        if it['kind'] == 'image':
            n += 1
            blocks.append(
                f'<figure class="ev-figure"><img src="{_data_uri(it)}" alt="{_esc(it["filename"])}" '
                f'width="{it["width"]}" height="{it["height"]}">'
                f'<figcaption>{_esc(lab["image"])} {n} — {_esc(it["filename"])}</figcaption></figure>')
        elif it['kind'] == 'http':
            n += 1
            pre = ''.join(
                f'<div class="ev-http-label">{_esc(name)}</div><pre class="ev-http">{_esc(text)}'
                f'{(chr(10) + _esc(lab["truncated"])) if cut else ""}</pre>'
                for name, text, cut in _http_parts(it, lab))
            blocks.append(f'<div class="ev-http-block"><div class="ev-caption">{_esc(lab["http"])} {n}</div>{pre}'
                          f'<div class="ev-note">{_esc(lab["redacted_note"])}</div></div>')
        elif it['kind'] == 'unreadable':
            blocks.append(f'<p class="ev-note">{_esc(lab["unreadable"])}: {_esc(it["filename"])}</p>')
        elif it['kind'] == 'skipped':
            blocks.append(f'<p class="ev-note">{_esc(lab["skipped"].format(n=it["count"]))}</p>')
    return f'<div class="ev-section"><div class="ev-heading">{_esc(lab["heading"])}</div>{"".join(blocks)}</div>'


HTML_CSS = '''
  .ev-section { margin-top: 12px; border-top: 1px dashed #cbd5e1; padding-top: 10px; }
  .ev-heading { font-weight: 600; font-size: 13px; color: #334155; margin-bottom: 8px; }
  .ev-figure { margin: 0 0 14px; }
  .ev-figure img { display: block; max-width: 100%; height: auto; border: 1px solid #cbd5e1; border-radius: 4px; background: #fff; }
  .ev-figure figcaption, .ev-caption { font-size: 12px; color: #64748b; margin-top: 4px; }
  .ev-http-block { margin-bottom: 14px; }
  .ev-http-label { font-size: 11px; font-weight: 600; color: #475569; margin: 6px 0 2px; text-transform: uppercase; letter-spacing: .5px; }
  .ev-http { margin: 0; padding: 8px 10px; background: #0f172a; color: #e2e8f0; border-radius: 4px; font-size: 12px; line-height: 1.45;
             white-space: pre-wrap; word-break: break-all; font-family: ui-monospace, Consolas, monospace; }
  .ev-note { font-size: 12px; color: #64748b; font-style: italic; margin: 4px 0; }
  @media print { .ev-figure, .ev-http-block { break-inside: avoid; } .ev-http { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; } }
'''


def _fit(width_px, height_px, max_w, max_h, unit_per_px):
    w, h = width_px * unit_per_px, height_px * unit_per_px
    scale = min(1.0, max_w / w, max_h / h)
    return w * scale, h * scale


def _wrap_lines(text):
    out = []
    for line in text.split('\n'):
        out.extend(textwrap.wrap(line, PDF_WRAP_CHARS, break_long_words=True, break_on_hyphens=False,
                                 replace_whitespace=False, drop_whitespace=False) or [''])
    return out


def render_pdf(items, lang):
    """xhtml2pdf için kanıt bloğu (yalnızca desteklenen basit HTML/CSS)."""
    if not items:
        return ''
    lab = labels(lang)
    blocks = []
    n = 0
    for it in items:
        if it['kind'] == 'image':
            n += 1
            w, h = _fit(it['width'], it['height'], PDF_MAX_W_PT, PDF_MAX_H_PT, 0.75)
            blocks.append(
                f'<div class="ev-figure"><img src="{_data_uri(it)}" width="{w:.0f}" height="{h:.0f}"/>'
                f'<div class="ev-caption">{_esc(lab["image"])} {n} &mdash; {_esc(it["filename"])}</div></div>')
        elif it['kind'] == 'http':
            n += 1
            parts = []
            for name, text, cut in _http_parts(it, lab):
                body = '<br/>'.join(_esc(line).replace('  ', '&nbsp; ') for line in _wrap_lines(text))
                if cut:
                    body += '<br/>' + _esc(lab['truncated'])
                parts.append(f'<div class="ev-http-label">{_esc(name)}</div><div class="ev-http">{body}</div>')
            blocks.append(f'<div class="ev-caption">{_esc(lab["http"])} {n}</div>{"".join(parts)}'
                          f'<div class="ev-note">{_esc(lab["redacted_note"])}</div>')
        elif it['kind'] == 'unreadable':
            blocks.append(f'<div class="ev-note">{_esc(lab["unreadable"])}: {_esc(it["filename"])}</div>')
        elif it['kind'] == 'skipped':
            blocks.append(f'<div class="ev-note">{_esc(lab["skipped"].format(n=it["count"]))}</div>')
    return f'<div class="ev-section"><div class="ev-heading">{_esc(lab["heading"])}</div>{"".join(blocks)}</div>'


PDF_CSS = '''
.ev-section { margin-top: 8px; padding-top: 6px; border-top: 0.5pt dashed #cbd5e1; }
.ev-heading { font-weight: bold; font-size: 9.5pt; color: #334155; margin-bottom: 4px; }
.ev-figure { margin-bottom: 8px; }
.ev-caption { font-size: 7.5pt; color: #64748b; margin-top: 2px; margin-bottom: 2px; }
.ev-http-label { font-size: 7pt; font-weight: bold; color: #475569; margin-top: 4px; }
.ev-http { font-size: 7pt; line-height: 1.3; background-color: #f1f5f9; border: 0.5pt solid #cbd5e1; padding: 4px 6px; }
.ev-note { font-size: 7.5pt; color: #64748b; font-style: italic; margin-bottom: 4px; }
'''


def add_docx(doc, items, lang='tr'):
    """Word raporunda bulgunun altına kanıtları ekler."""
    if not items:
        return
    from docx.shared import Inches, Pt, RGBColor

    lab = labels(lang)
    doc.add_paragraph(lab['heading'] + ':').runs[0].bold = True
    grey = RGBColor(0x64, 0x74, 0x8B)
    n = 0
    for it in items:
        if it['kind'] == 'image':
            n += 1
            w, h = _fit(it['width'], it['height'], DOCX_MAX_W_IN, DOCX_MAX_H_IN, 1 / 96)
            try:
                doc.add_picture(io.BytesIO(it['data']), width=Inches(w), height=Inches(h))
            except Exception:
                run = doc.add_paragraph().add_run('%s: %s' % (lab['unreadable'], it['filename']))
                run.italic = True
                continue
            cap = doc.add_paragraph().add_run('%s %d — %s' % (lab['image'], n, it['filename']))
            cap.italic, cap.font.size, cap.font.color.rgb = True, Pt(8.5), grey
        elif it['kind'] == 'http':
            n += 1
            head = doc.add_paragraph().add_run('%s %d' % (lab['http'], n))
            head.italic, head.font.size, head.font.color.rgb = True, Pt(8.5), grey
            for name, text, cut in _http_parts(it, lab):
                doc.add_paragraph().add_run(name).bold = True
                p = doc.add_paragraph()
                lines = text.split('\n') + ([lab['truncated']] if cut else [])
                for i, line in enumerate(lines):
                    run = p.add_run(_xml_safe(line))
                    run.font.name, run.font.size = 'Consolas', Pt(8)
                    if i < len(lines) - 1:
                        run.add_break()
            note = doc.add_paragraph().add_run(lab['redacted_note'])
            note.italic, note.font.size, note.font.color.rgb = True, Pt(8), grey
        elif it['kind'] in ('unreadable', 'skipped'):
            text = ('%s: %s' % (lab['unreadable'], it['filename']) if it['kind'] == 'unreadable'
                    else lab['skipped'].format(n=it['count']))
            run = doc.add_paragraph().add_run(text)
            run.italic, run.font.color.rgb = True, grey


def _xml_safe(text):
    """Word XML'inde izin verilmeyen kontrol karakterlerini atar (HTTP yanıtında olabilir)."""
    return ''.join(ch for ch in text if ch in '\t\n' or ord(ch) >= 0x20 and not 0xD800 <= ord(ch) <= 0xDFFF
                   and ch not in '\ufffe\uffff')
