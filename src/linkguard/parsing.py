from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlsplit

NON_WEB_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob"})

# أشهر النطاقات المركبة (نوسّعها لاحقاً بالقائمة الكاملة Public Suffix List)
MULTIPART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa", "med.sa",
    "com.eg", "com.tr", "com.au", "co.in", "co.jp", "com.br", "com.ae",
})

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff"), None)
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_NUM_PART = re.compile(r"^(0[xX][0-9a-fA-F]+|\d+)$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class InvalidURLError(ValueError):
    pass


@dataclass
class ParsedURL:
    raw: str
    normalized: str = ""
    scheme: str = ""
    userinfo: str = ""
    host: str = ""
    unicode_host: str = ""
    ascii_host: str = ""
    port: Optional[int] = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    assumed_scheme: bool = False
    is_ip: bool = False
    obfuscated_ip: bool = False
    labels: Optional[List[str]] = None
    tld: str = ""
    suffix: str = ""
    registered_domain: str = ""
    registered_label: str = ""
    subdomain: str = ""

    def __post_init__(self):
        if self.labels is None:
            self.labels = []


def _classify_ip(host: str):
    """يرجع (is_ip, obfuscated) ويكتشف حيل مثل http://3232235777"""
    try:
        ipaddress.ip_address(host.split("%")[0])
        return True, False
    except ValueError:
        pass
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(_NUM_PART.match(p) for p in parts):
        return True, True
    return False, False


def _to_unicode(host: str) -> str:
    if "xn--" in host:
        try:
            return host.encode("ascii").decode("idna")
        except UnicodeError:
            return host
    return host


def _to_ascii(host: str) -> str:
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _split_domain(labels: List[str]):
    if len(labels) == 1:
        return "", labels[0], labels[0], ""
    n = 2 if ".".join(labels[-2:]) in MULTIPART_SUFFIXES else 1
    if len(labels) <= n:
        return ".".join(labels), labels[0], ".".join(labels), ""
    suffix = ".".join(labels[-n:])
    label = labels[-n - 1]
    return suffix, label, f"{label}.{suffix}", ".".join(labels[:-n - 1])


def parse_url(raw: str) -> ParsedURL:
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidURLError("empty URL")

    text = _CONTROL.sub("", raw.strip().translate(_ZERO_WIDTH))

    scheme = None
    m = _SCHEME_RE.match(text)
    if m:
        cand = m.group(1).lower()
        if cand in NON_WEB_SCHEMES or text[m.end():].startswith("//"):
            scheme = cand
    assumed = False
    if scheme is None:
        text = "http://" + text.lstrip("/")
        scheme, assumed = "http", True

    if scheme in NON_WEB_SCHEMES:
        return ParsedURL(raw=raw.strip(), normalized=text, scheme=scheme)

    try:
        parts = urlsplit(text)
        hostname = parts.hostname or ""
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError(str(exc)) from exc

    host = hostname.rstrip(".")
    if not host:
        raise InvalidURLError("URL has no host")

    userinfo = parts.netloc.rpartition("@")[0] if "@" in parts.netloc else ""
    is_ip, obfuscated = _classify_ip(host)
    unicode_host = _to_unicode(host)
    ascii_host = _to_ascii(unicode_host)

    labels: List[str] = []
    tld = suffix = reg_label = reg_domain = subdomain = ""
    if not is_ip:
        labels = unicode_host.split(".")
        tld = labels[-1]
        suffix, reg_label, reg_domain, subdomain = _split_domain(labels)

    shown_host = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    normalized = (
        f"{scheme}://{shown_host}"
        f"{':' + str(port) if port else ''}"
        f"{parts.path or '/'}"
        f"{'?' + parts.query if parts.query else ''}"
        f"{'#' + parts.fragment if parts.fragment else ''}"
    )

    return ParsedURL(
        raw=raw.strip(), normalized=normalized, scheme=scheme, userinfo=userinfo,
        host=host, unicode_host=unicode_host, ascii_host=ascii_host, port=port,
        path=parts.path, query=parts.query, fragment=parts.fragment,
        assumed_scheme=assumed, is_ip=is_ip, obfuscated_ip=obfuscated,
        labels=labels, tld=tld, suffix=suffix, registered_domain=reg_domain,
        registered_label=reg_label, subdomain=subdomain,
    )
