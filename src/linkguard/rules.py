from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Tuple

from .models import Finding, Severity

T_LINK = "T1204.001"     # User Execution: Malicious Link
T_FILE = "T1204.002"     # User Execution: Malicious File
T_PHISH = "T1566.002"    # Phishing: Spearphishing Link
T_DOMAIN = "T1583.001"   # Acquire Infrastructure: Domains
T_MASQ = "T1036"         # Masquerading
T_OBFUSC = "T1027"       # Obfuscated Files or Information


@dataclass(frozen=True)
class Rule:
    severity: Severity
    points: int
    mitre: Tuple[str, ...] = ()


S = Severity

RULES: Dict[str, Rule] = {
    "LEX_DANGEROUS_SCHEME": Rule(S.CRITICAL, 50, (T_LINK,)),
    "LEX_OBFUSCATED_IP": Rule(S.CRITICAL, 40, (T_OBFUSC, T_LINK)),
    "LEX_IP_HOST": Rule(S.HIGH, 25, (T_PHISH,)),
    "LEX_USERINFO": Rule(S.HIGH, 45, (T_PHISH, T_MASQ)),
    "LEX_EXECUTABLE_DOWNLOAD": Rule(S.HIGH, 25, (T_FILE,)),
    "LEX_DOUBLE_EXTENSION": Rule(S.HIGH, 30, (T_FILE, T_MASQ)),
    "LEX_SUSPICIOUS_TLD": Rule(S.MEDIUM, 12, (T_DOMAIN,)),
    "LEX_MANY_SUBDOMAINS": Rule(S.MEDIUM, 10, (T_PHISH,)),
    "LEX_KEYWORDS_HOST": Rule(S.MEDIUM, 12, (T_PHISH,)),
    "LEX_REDIRECT_PARAM": Rule(S.MEDIUM, 10, (T_PHISH,)),
    "LEX_VERY_LONG_URL": Rule(S.MEDIUM, 10, (T_OBFUSC,)),
    "LEX_NO_HTTPS": Rule(S.LOW, 8),
    "LEX_LONG_URL": Rule(S.LOW, 5, (T_OBFUSC,)),
    "LEX_NONSTANDARD_PORT": Rule(S.LOW, 6),
    "LEX_KEYWORDS_PATH": Rule(S.LOW, 5, (T_PHISH,)),
    "LEX_ENCODED_CHARS": Rule(S.LOW, 5, (T_OBFUSC,)),
    "LEX_MANY_HYPHENS": Rule(S.LOW, 5, (T_DOMAIN,)),
    "HOMO_MIXED_SCRIPT": Rule(S.HIGH, 45, (T_DOMAIN, T_MASQ)),
    "HOMO_WHOLE_SCRIPT": Rule(S.HIGH, 45, (T_DOMAIN, T_MASQ)),
    "HOMO_PUNYCODE": Rule(S.MEDIUM, 10, (T_DOMAIN,)),
    "HOMO_IDN": Rule(S.INFO, 0),
    "BRAND_TYPOSQUAT": Rule(S.HIGH, 45, (T_DOMAIN, T_MASQ, T_PHISH)),
    "BRAND_IN_SUBDOMAIN": Rule(S.HIGH, 40, (T_DOMAIN, T_MASQ, T_PHISH)),
    "BRAND_IN_DOMAIN": Rule(S.HIGH, 30, (T_DOMAIN, T_MASQ, T_PHISH)),
    "BRAND_RISKY_TLD": Rule(S.MEDIUM, 20, (T_DOMAIN, T_PHISH)),
    "SHORTENER": Rule(S.MEDIUM, 15, (T_LINK,)),
}


def make_finding(rule_id: str, **params) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id=rule_id, severity=rule.severity, points=rule.points,
                   mitre=rule.mitre, params=params)
