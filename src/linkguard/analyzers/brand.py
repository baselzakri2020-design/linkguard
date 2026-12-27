from __future__ import annotations
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import List, Optional, Set, Tuple

from ..models import Finding
from ..parsing import ParsedURL
from ..rules import RULES, make_finding
from .homograph import skeleton
from .lexical import SUSPICIOUS_TLDS


@dataclass(frozen=True)
class Brand:
    id: str
    display: str
    domains: Tuple[str, ...]


@lru_cache(maxsize=1)
def load_brands() -> Tuple[Brand, ...]:
    raw = files("linkguard").joinpath("data/brands.json").read_text(encoding="utf-8")
    return tuple(Brand(b["id"], b["display"], tuple(b["domains"])) for b in json.loads(raw)["brands"])


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _variants(token: str) -> Set[str]:
    base = skeleton(token)
    for src, dst in (("0", "o"), ("3", "e"), ("5", "s"), ("$", "s"), ("@", "a")):
        base = base.replace(src, dst)
    outs = {base, base.replace("1", "l"), base.replace("1", "i")}
    for src, dst in (("rn", "m"), ("vv", "w"), ("cl", "d")):
        outs |= {o.replace(src, dst) for o in outs}
    return outs


def _is_lookalike(token: str, brand_id: str) -> bool:
    if token == brand_id or len(brand_id) < 5:
        return False
    if brand_id in _variants(token):
        return True
    n = len(brand_id)
    limit = 2 if n >= 9 else 1 if n >= 6 else 0
    sk = skeleton(token)
    return limit > 0 and abs(len(sk) - n) <= limit and levenshtein(sk, brand_id) <= limit


def _tokens(label: str) -> List[str]:
    return [t for t in re.split(r"[-_]", label) if t]


def analyze(url: ParsedURL) -> List[Finding]:
    if url.is_ip or not url.registered_domain or not url.suffix:
        return []

    brands = load_brands()
    reg = url.registered_domain
    if any(reg in b.domains for b in brands):
        return []

    sub_tokens = [t for lbl in url.subdomain.split(".") if lbl for t in _tokens(lbl)]
    reg_tokens = _tokens(url.registered_label)
    best: Optional[Tuple[int, Finding]] = None

    def consider(rule_id: str, brand: Brand, **extra):
        nonlocal best
        f = make_finding(rule_id, brand=brand.display, domain=reg,
                         legit=", ".join(brand.domains[:3]), **extra)
        if best is None or f.points > best[0]:
            best = (f.points, f)

    for brand in brands:
        bid = brand.id
        if bid in sub_tokens:
            consider("BRAND_IN_SUBDOMAIN", brand, label=url.subdomain)
        for tok in reg_tokens:
            if tok == bid:
                if len(reg_tokens) > 1:
                    consider("BRAND_IN_DOMAIN", brand, label=url.registered_label)
                elif url.tld.lower() in SUSPICIOUS_TLDS:
                    consider("BRAND_RISKY_TLD", brand, label=url.registered_label)
            elif _is_lookalike(tok, bid):
                consider("BRAND_TYPOSQUAT", brand, label=url.registered_label)
            elif len(bid) >= 6 and bid in skeleton(tok):
                consider("BRAND_IN_DOMAIN", brand, label=url.registered_label)

    return [best[1]] if best else []


assert "BRAND_TYPOSQUAT" in RULES
