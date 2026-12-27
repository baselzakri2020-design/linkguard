from __future__ import annotations
from typing import List

from ..models import Finding
from ..parsing import ParsedURL
from ..rules import make_finding

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id",
    "lnkd.in", "bl.ink", "short.io", "v.gd", "qr.ae", "adf.ly", "tr.ee",
})


def analyze(url: ParsedURL) -> List[Finding]:
    if url.is_ip or not url.registered_domain:
        return []
    if url.registered_domain in SHORTENERS:
        return [make_finding("SHORTENER", host=url.registered_domain)]
    return []
