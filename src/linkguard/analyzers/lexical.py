from __future__ import annotations
import re
from typing import List
from urllib.parse import parse_qsl

from ..models import Finding
from ..parsing import NON_WEB_SCHEMES, ParsedURL
from ..rules import make_finding

SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov", "work",
    "support", "loan", "icu", "cyou", "buzz", "rest", "monster", "sbs", "cfd",
    "bid", "win", "country", "stream", "download", "men", "date",
})

HOST_KEYWORDS = (
    "login", "signin", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "password", "wallet", "recover", "unlock", "suspend",
    "billing", "validate", "authenticate",
)
PATH_KEYWORDS = HOST_KEYWORDS + ("bank", "payment", "invoice", "otp", "support")

EXEC_EXTS = frozenset({
    "exe", "scr", "bat", "cmd", "msi", "apk", "jar", "vbs", "js", "ps1",
    "lnk", "iso", "dmg", "pkg", "hta", "dll",
})
_DOC_EXTS = "pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar"
_DOUBLE_EXT = re.compile(rf"\.({_DOC_EXTS})\.({'|'.join(sorted(EXEC_EXTS))})$", re.I)
_REDIRECT_NAMES = {"url", "redirect", "redirect_uri", "redir", "next", "return",
                   "returnurl", "dest", "destination", "target", "goto", "continue"}


def analyze(url: ParsedURL) -> List[Finding]:
    out: List[Finding] = []

    if url.scheme in NON_WEB_SCHEMES:
        return [make_finding("LEX_DANGEROUS_SCHEME", scheme=url.scheme)]

    if url.scheme != "https":
        out.append(make_finding("LEX_NO_HTTPS"))

    if url.obfuscated_ip:
        out.append(make_finding("LEX_OBFUSCATED_IP", host=url.host))
    elif url.is_ip:
        out.append(make_finding("LEX_IP_HOST", host=url.host))

    if url.userinfo:
        out.append(make_finding("LEX_USERINFO", userinfo=url.userinfo, host=url.host))

    length = len(url.raw)
    if length > 200:
        out.append(make_finding("LEX_VERY_LONG_URL", length=length))
    elif length > 100:
        out.append(make_finding("LEX_LONG_URL", length=length))

    if url.port not in (None, 80, 443):
        out.append(make_finding("LEX_NONSTANDARD_PORT", port=url.port))

    if not url.is_ip:
        if url.tld.lower() in SUSPICIOUS_TLDS:
            out.append(make_finding("LEX_SUSPICIOUS_TLD", tld=url.tld))

        sub_count = len(url.subdomain.split(".")) if url.subdomain else 0
        if sub_count >= 3:
            out.append(make_finding("LEX_MANY_SUBDOMAINS", count=sub_count, host=url.unicode_host))

        hyphens = url.registered_label.count("-")
        if hyphens >= 3:
            out.append(make_finding("LEX_MANY_HYPHENS", count=hyphens, host=url.unicode_host))

        host_hits = [k for k in HOST_KEYWORDS if k in url.unicode_host.lower()]
        if host_hits:
            out.append(make_finding("LEX_KEYWORDS_HOST", keywords=", ".join(host_hits[:4])))

    path_hits = [k for k in PATH_KEYWORDS if k in url.path.lower()]
    if path_hits:
        out.append(make_finding("LEX_KEYWORDS_PATH", keywords=", ".join(path_hits[:4])))

    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url.path + url.query))
    if encoded >= 10:
        out.append(make_finding("LEX_ENCODED_CHARS", count=encoded))

    for name, value in parse_qsl(url.query):
        v = value.strip().lower()
        if v.startswith(("http://", "https://", "//")) or (
            name.lower() in _REDIRECT_NAMES and "://" in v
        ):
            out.append(make_finding("LEX_REDIRECT_PARAM", param=name))
            break

    filename = url.path.rsplit("/", 1)[-1]
    if _DOUBLE_EXT.search(filename):
        out.append(make_finding("LEX_DOUBLE_EXTENSION", filename=filename))
    elif "." in filename and filename.rsplit(".", 1)[-1].lower() in EXEC_EXTS:
        out.append(make_finding("LEX_EXECUTABLE_DOWNLOAD", ext=filename.rsplit(".", 1)[-1].lower()))

    return out
