"""
Kapsam eşleştirme -- js/attack-surface.js'deki scopeItemMatches/scopeStatus
ile aynı, bilinçli olarak muhafazakâr kurallar:

  "example.com"    -> yalnızca example.com
  "*.example.com"  -> example.com'un alt alan adları (example.com'un kendisi değil)
  ip               -> birebir eşleşme
  cidr             -> IPv4 aralığı

Recon, alt alan adlarına sürüm/teknoloji tespiti için istek atmadan önce bu
modülle kapsamı kontrol eder: yalnızca 'in' olan alt alan adlarına istek gider.
"""

import ipaddress


def _norm(value):
    return str(value or '').strip().lower().rstrip('.')


def item_matches(host, item):
    h, v = _norm(host), _norm(item.get('value'))
    if not h or not v:
        return False
    kind = item.get('type')
    if kind == 'ip':
        return h == v
    if kind == 'cidr':
        try:
            return ipaddress.ip_address(h) in ipaddress.ip_network(v, strict=False)
        except ValueError:
            return False
    if v.startswith('*.'):
        return h.endswith('.' + v[2:])
    return h == v


def scope_status(host, items):
    """'undefined' (kapsam yok) | 'out' | 'in' | 'unknown'. Kapsam dışı kural önceliklidir."""
    items = list(items or [])
    if not items:
        return 'undefined'
    if any(not i.get('in_scope') and item_matches(host, i) for i in items):
        return 'out'
    if any(i.get('in_scope') and item_matches(host, i) for i in items):
        return 'in'
    return 'unknown'
