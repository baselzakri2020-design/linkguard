from __future__ import annotations
import unicodedata
from typing import List, Set

from ..models import Finding
from ..parsing import ParsedURL
from ..rules import make_finding

CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q",
    "ԝ": "w", "ɡ": "g", "ı": "i",
    "ο": "o", "ν": "v", "ρ": "p", "α": "a", "ι": "i", "κ": "k", "τ": "t",
}


def skeleton(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    return "".join(CONFUSABLES.get(ch, ch) for ch in text)


def _script(ch: str) -> str:
    try:
        first = unicodedata.name(ch).split()[0]
    except ValueError:
        return "UNKNOWN"
    if first.startswith(("HIRAGANA", "KATAKANA", "CJK")):
        return "CJK"
    return first


def scripts_of(label: str) -> Set[str]:
    return {_script(ch) for ch in label if ch.isalpha()}


def analyze(url: ParsedURL) -> List[Finding]:
    if url.is_ip or not url.labels:
        return []
    out: List[Finding] = []

    if any(lbl.startswith("xn--") for lbl in url.ascii_host.split(".")):
        out.append(make_finding("HOMO_PUNYCODE", unicode_host=url.unicode_host))

    flagged = False
    for label in url.labels:
        if label.isascii():
            continue
        scripts = scripts_of(label)
        if len(scripts) > 1:
            out.append(make_finding("HOMO_MIXED_SCRIPT", label=label,
                                    scripts=" + ".join(sorted(s.title() for s in scripts))))
            flagged = True
            break
        sk = skeleton(label)
        if "LATIN" not in scripts and sk.isascii() and len(sk) >= 3 and sk.replace("-", "").isalnum():
            out.append(make_finding("HOMO_WHOLE_SCRIPT", label=label, skeleton=sk))
            flagged = True
            break

    if not flagged and not url.unicode_host.isascii():
        scripts = set()
        for label in url.labels:
            scripts |= scripts_of(label)
        out.append(make_finding("HOMO_IDN", scripts=", ".join(sorted(s.title() for s in scripts)) or "-"))
    return out
