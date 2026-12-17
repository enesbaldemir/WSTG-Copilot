"""
PDF Profesyonel Rapor.

report_html.py'nin ayni veri hazirlama mantigini (bulgu filtreleme/siralama,
severity sayimi, genel risk etiketi) yeniden kullanir, ama CIKTI olarak
gercek, indirilebilir bir PDF dosyasi uretir -- tarayicinin "Yazdir / PDF
olarak kaydet" diyaloguna ihtiyac duymadan.

Neden WeasyPrint/pdfkit DEGIL:
  report_html.py'deki ayni gerekce burada da gecerli -- bu araclar sistem
  seviyesinde ek bagimlilik ister (WeasyPrint: GTK/Pango/Cairo runtime,
  pdfkit: wkhtmltopdf binary'si). Bircok pentester Windows'ta calisiyor ve
  bu kurulumlar orada sikca sorun cikariyor.

Neden xhtml2pdf:
  Saf Python -- tek bagimliligi reportlab (zaten pip ile duz kuruluyor,
  hicbir sistem paketi/binary gerektirmiyor). `pip install -r
  requirements.txt` disinda HICBIR EK ADIM gerekmez, Windows dahil her
  platformda calisir.

Turkce karakter notu (onemli):
  xhtml2pdf varsayilan olarak PDF'in standart 14 fontunu (Helvetica vb.)
  kullanir; bu fontlar WinAnsi/Latin-1 kodlamasindadir ve Turkce'ye ozgu
  ğ/Ğ, ş/Ş, ı/İ karakterlerini İCERMEZ (ç/ö/ü Latin-1'de oldugu icin sorun
  cikarmaz, ama ğ/ş/ı/İ bos kare olarak basilir). Bunu cozmek icin
  reportlab'in kendi paketiyle birlikte gelen Bitstream Vera TTF fontlarini
  (Vera*.ttf) gomuyoruz -- bu fontlar WGL4 kapsamina sahip oldugu icin
  Turkce alfabenin tamamini dogru basar. Ekstra bir font dosyasi
  indirmeye/pakete eklemeye gerek yok: reportlab zaten xhtml2pdf'in
  bagimliligi oldugu icin bu dosyalar her kurulumda hazir gelir.

Windows notu (onemli):
  Fontlar CSS @font-face ile VERILMEZ. xhtml2pdf @font-face dosyasini once
  acik tuttugu bir NamedTemporaryFile'a kopyalar, sonra reportlab ayni
  dosyayi ADIYLA tekrar acar. Linux/macOS buna izin verir; Windows vermez
  ve rapor "PermissionError: [Errno 13] ... .ttf" ile 500 doner. Bunun
  yerine fontlari reportlab'e kendi yerlerinden (_register_fonts) bir kez
  kaydedip xhtml2pdf'in font tablosuna "Vera" adiyla ekliyoruz; boylece
  hicbir gecici font dosyasi olusmaz.
"""

import io
import os
import threading

import reportlab
from reportlab.lib.fonts import addMapping
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from xhtml2pdf import default as pisa_default
from xhtml2pdf import pisa

import report_authz
import report_evidence
import report_format
from report_html import (
    SEVERITY_ORDER, SEVERITY_HEX, _esc, _severity_counts, _sorted_findings,
    _filter_findings, _overall_risk_label, _is_safe_data_uri,
)

_FONT_DIR = os.path.join(os.path.dirname(reportlab.__file__), 'fonts')
FONT_FAMILY = 'Vera'
# (kalin, italik) -> (reportlab font adi, dosya)
_FONT_FILES = {
    (0, 0): ('WSTGVera', 'Vera.ttf'),
    (1, 0): ('WSTGVera-Bold', 'VeraBd.ttf'),
    (0, 1): ('WSTGVera-Italic', 'VeraIt.ttf'),
    (1, 1): ('WSTGVera-BoldItalic', 'VeraBI.ttf'),
}
_fonts_lock = threading.Lock()
_fonts_registered = False


class PdfReportError(Exception):
    pass


def _register_fonts():
    """Vera ailesini reportlab'e dogrudan (gecici dosya olmadan) kaydeder.

    Islem basina bir kez calisir. CSS'teki font-family: "Vera" xhtml2pdf'in
    DEFAULT_FONT tablosu uzerinden buraya cozulur; kalin/italik varyantlar
    reportlab'in addMapping tablosundan secilir."""
    global _fonts_registered
    if _fonts_registered:
        return
    with _fonts_lock:
        if _fonts_registered:
            return
        try:
            for (bold, italic), (name, filename) in _FONT_FILES.items():
                if name not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont(name, os.path.join(_FONT_DIR, filename)))
            # xhtml2pdf kalin/italigi CSS ailesine ("Vera") degil, cozdugu
            # font adina ("WSTGVera") gore arar; ikisini de esle.
            for family in (FONT_FAMILY, _FONT_FILES[(0, 0)][0]):
                for (bold, italic), (name, _) in _FONT_FILES.items():
                    addMapping(family, bold, italic, name)
        except Exception as e:  # font dosyasi eksik/bozuk reportlab kurulumu
            raise PdfReportError(f'PDF fontu yüklenemedi: {e}') from e
        pisa_default.DEFAULT_FONT[FONT_FAMILY.lower()] = _FONT_FILES[(0, 0)][0]
        _fonts_registered = True


def _render_findings_pdf(sorted_findings, lang, template, evidence=None):
    if not sorted_findings:
        empty = ('Bu değerlendirmede bulgu tespit edilmemiştir.' if lang == 'tr'
                 else 'No findings were identified in this assessment.')
        return f'<p class="empty-state">{empty}</p>'

    items = []
    for f in sorted_findings:
        sev = (f.get('severity') or 'info').lower()
        color = SEVERITY_HEX.get(sev, SEVERITY_HEX['info'])
        code = f.get('finding_code') or (f"FND-{f['id']:04d}" if f.get('id') else '')
        meta_bits = []
        if f.get('cvss_score') is not None:
            meta_bits.append(f"CVSS {f['cvss_score']}")
        if f.get('cwe'):
            meta_bits.append(_esc(f['cwe']))
        if f.get('test_id'):
            meta_bits.append(_esc(f['test_id']))
        meta_line = ' &middot; '.join(meta_bits)

        body_blocks = [f'<p>{_esc(f.get("description") or "")}</p>']
        if template != 'executive':
            if f.get('endpoint'):
                body_blocks.append(f'<p><b>{"Endpoint" if lang=="tr" else "Endpoint"}:</b> {_esc(f["endpoint"])}</p>')
            if (f.get('steps_to_reproduce') or '').strip():
                steps = '<br/>'.join(_esc(line) for line in f['steps_to_reproduce'].strip().splitlines())
                body_blocks.append(f'<p><b>{"Tekrarlama adımları" if lang=="tr" else "Steps to reproduce"}:</b><br/>{steps}</p>')
            if f.get('impact'):
                body_blocks.append(f'<p><b>{"Etki" if lang=="tr" else "Impact"}:</b> {_esc(f["impact"])}</p>')
            if f.get('remediation'):
                body_blocks.append(f'<p><b>{"Giderim" if lang=="tr" else "Remediation"}:</b> {_esc(f["remediation"])}</p>')
        # Kanıt görselleri bulguyu bir sayfadan uzun yapabilir: o zaman bulgu
        # kutusunun sayfalar arasında bölünmesine izin verilir.
        breakable = ''
        if template != 'executive' and evidence and f.get('id') in evidence:
            body_blocks.append(report_evidence.render_pdf(evidence[f['id']], lang))
            breakable = ' page-break-inside:auto;'

        items.append(f'''
        <div class="finding-item" style="border-left-color:{color};{breakable}">
          <table class="finding-header-table"><tr>
            <td class="finding-code">{_esc(code)}</td>
            <td class="sev-chip-cell"><span class="sev-chip" style="background:{color};">{sev.upper()}</span></td>
            <td class="finding-title">{_esc(f.get('title') or '')}</td>
          </tr></table>
          <div class="finding-meta">{meta_line}</div>
          {''.join(body_blocks)}
        </div>''')
    return ''.join(items)


def build_pdf_report(project, findings, all_results, options=None, executive_summary=None, lang='tr', authz=None,
                     evidence=None):
    """report_html.build_html_report ile ayni imza/parametreler; donus
    degeri (bytes) hazir bir PDF dosyasidir. Hata durumunda PdfReportError
    firlatir."""
    options = options or {}
    title = options.get('title') or f"{project.get('name', '')} Security Assessment"
    client_name = options.get('client_name') or project.get('client') or ''
    pentester_name = options.get('pentester_name') or ''
    date_range = options.get('date_range') or ''
    logo_uri = options.get('logo_data_uri')
    template = options.get('template') or 'standard'
    confidential = bool(options.get('confidential'))

    scoped_findings = _filter_findings(findings, options.get('include'))
    sorted_findings = _sorted_findings(scoped_findings)
    sev_counts = _severity_counts(scoped_findings)
    risk_label, risk_color = _overall_risk_label(sev_counts, lang)

    # Kapsam, sadece sonucu olan testlere göre değil tüm checklist'e göre hesaplanır
    # (proje panosuyla aynı sayılar: örn. 38/98).
    cov = report_format.report_coverage(all_results, lang)

    if not executive_summary:
        executive_summary = report_format.default_executive_summary(cov, len(scoped_findings), risk_label, lang)

    logo_html = ''
    if _is_safe_data_uri(logo_uri):
        logo_html = f'<img class="report-logo" src="{_esc(logo_uri)}"/>'

    confidential_html = ''
    if confidential:
        label = 'GİZLİ' if lang == 'tr' else 'CONFIDENTIAL'
        confidential_html = f'<div class="confidential-banner">{label}</div>'

    sev_table_cells = ''.join(
        f'<td style="background:{SEVERITY_HEX[s]};"><div class="sev-count">{sev_counts[s]}</div>'
        f'<div class="sev-label">{s.upper()}</div></td>'
        for s in SEVERITY_ORDER
    )

    findings_html = _render_findings_pdf(sorted_findings, lang, template, evidence)
    authz_html = report_authz.render_pdf(report_authz.prepare(authz), lang, template) if authz else ''

    coverage_html = ''
    if all_results:
        completed_label = 'Tamamlanan' if lang == 'tr' else 'Completed'
        coverage_rows = ''.join(
            f"<p>{_esc(line['label'])}: {completed_label} <b>{line['completed']}/{line['total']}</b> "
            f"({line['pct_text']})</p>"
            for line in cov['lines']
        )
        coverage_html = f'''
        <div class="report-section">
          <h2>{'Test Kapsamı' if lang == 'tr' else 'Test Coverage'}</h2>
          {coverage_rows}
        </div>'''

    generated_at = report_format.format_generated_at(lang=lang)

    html = f'''<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<style>
@page {{
  size: a4 portrait;
  margin: 2.6cm 1.8cm 2.2cm 1.8cm;
  @frame footer_frame {{
    -pdf-frame-content: footerContent;
    bottom: 1cm; margin-left: 1.8cm; margin-right: 1.8cm; height: 1.2cm;
  }}
}}

body {{ font-family: "Vera"; font-size: 9.5pt; color: #1e293b; }}
#footerContent {{ text-align: center; font-size: 7.5pt; color: #94a3b8; border-top: 0.5pt solid #cbd5e1; padding-top: 4px; }}

.confidential-banner {{ background-color: #991818; color: #ffffff; text-align: center; padding: 6px; font-weight: bold; }}

.report-cover {{ text-align: center; padding-top: 40px; }}
.report-logo {{ max-height: 60px; }}
.report-cover h1 {{ font-size: 22pt; color: #0f172a; margin-bottom: 4px; }}
.report-subtitle {{ color: #64748b; font-size: 11pt; margin-bottom: 30px; }}
.cover-meta {{ margin: 0 auto; width: 70%; }}
.cover-meta td {{ padding: 5px 10px; font-size: 10pt; border-bottom: 0.5pt solid #e2e8f0; }}
.cover-meta td.k {{ color: #64748b; font-weight: bold; width: 40%; }}

.report-section {{ margin-top: 18px; margin-bottom: 10px; page-break-inside: avoid; }}
.report-section h2 {{ font-size: 13pt; color: #0f172a; border-bottom: 1pt solid #e2e8f0; padding-bottom: 6px; }}

.risk-badge {{ display: inline; color: #ffffff; padding: 4px 12px; font-weight: bold; }}

.sev-summary-table {{ width: 100%; border-collapse: collapse; }}
.sev-summary-table td {{ color: #ffffff; text-align: center; padding: 10px 2px; width: 20%; }}
.sev-count {{ font-size: 16pt; font-weight: bold; }}
.sev-label {{ font-size: 8pt; }}

.finding-item {{ border-left: 3pt solid #475569; padding: 8px 10px; margin-bottom: 12px; background-color: #f8fafc; page-break-inside: avoid; }}
.finding-header-table {{ width: 100%; }}
.finding-header-table td {{ vertical-align: middle; padding: 0; border: none; }}
.finding-code {{ font-size: 8pt; color: #64748b; width: 90px; }}
.sev-chip-cell {{ width: 70px; }}
.sev-chip {{ color: #ffffff; font-size: 7.5pt; font-weight: bold; padding: 2px 6px; }}
.finding-title {{ font-weight: bold; font-size: 10.5pt; }}
.finding-meta {{ font-size: 8pt; color: #64748b; margin: 3px 0 6px; }}
.finding-item p {{ margin: 4px 0; font-size: 9.5pt; line-height: 1.4; }}
.empty-state {{ color: #64748b; font-style: italic; }}
{report_authz.PDF_CSS}
{report_evidence.PDF_CSS}
</style>
</head>
<body>
<div id="footerContent">{_esc(project.get('name', ''))} &middot; {generated_at}</div>

{confidential_html}

<div class="report-cover">
  {logo_html}
  <h1>{_esc(title)}</h1>
  <p class="report-subtitle">{'Sızma Testi Değerlendirme Raporu' if lang == 'tr' else 'Penetration Test Assessment Report'}</p>
  <table class="cover-meta">
    <tr><td class="k">{'Müşteri' if lang == 'tr' else 'Client'}</td><td>{_esc(client_name) or '-'}</td></tr>
    <tr><td class="k">{'Test Uzmanı' if lang == 'tr' else 'Pentester'}</td><td>{_esc(pentester_name) or '-'}</td></tr>
    <tr><td class="k">{'Tarih Aralığı' if lang == 'tr' else 'Date Range'}</td><td>{_esc(date_range) or '-'}</td></tr>
    <tr><td class="k">{'Oluşturulma' if lang == 'tr' else 'Generated'}</td><td>{generated_at}</td></tr>
  </table>
</div>

<div style="page-break-before: always;"></div>

<div class="report-section">
  <h2>{'Yönetici Özeti' if lang == 'tr' else 'Executive Summary'}</h2>
  <p>{_esc(executive_summary)}</p>
  <div class="risk-badge" style="background-color:{risk_color};">
    {'Genel Risk' if lang == 'tr' else 'Overall Risk'}: {risk_label}
  </div>
</div>

<div class="report-section">
  <h2>{'Risk Özeti' if lang == 'tr' else 'Risk Summary'}</h2>
  <table class="sev-summary-table"><tr>{sev_table_cells}</tr></table>
</div>

{coverage_html}

<div class="report-section" style="page-break-inside:auto;">
  <h2>{'Bulgular' if lang == 'tr' else 'Findings'}</h2>
  {findings_html}
</div>

{authz_html}

<div class="report-section">
  <h2>{'Ekler' if lang == 'tr' else 'Appendices'}</h2>
  <p>{'Test Kapsam Matrisi' if lang == 'tr' else 'Test Coverage Matrix'}: {cov['completed']}/{cov['total']}</p>
  <p>{'Toplam Bulgu' if lang == 'tr' else 'Total Findings'}: {len(scoped_findings)}</p>
</div>

</body>
</html>'''

    return html_to_pdf(html)


def html_to_pdf(html):
    """xhtml2pdf ile HTML -> PDF (BytesIO). Vera fontlarını kaydeder; CSS
    font-family: "Vera" kullanılmalıdır (Türkçe karakterler için)."""
    _register_fonts()
    buf = io.BytesIO()
    result = pisa.CreatePDF(io.StringIO(html), dest=buf, encoding='utf-8')
    if result.err:
        raise PdfReportError('PDF oluşturulamadı (xhtml2pdf hata kodu: %s)' % result.err)
    buf.seek(0)
    return buf
