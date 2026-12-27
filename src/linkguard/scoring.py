from __future__ import annotations
from typing import Iterable, Tuple

from .models import Finding, Severity, Verdict

SUSPICIOUS_AT = 20
DANGEROUS_AT = 45
CRITICAL_FLOOR = 70


def compute(findings: Iterable[Finding]) -> Tuple[int, Verdict]:
    findings = list(findings)
    total = min(100, sum(f.points for f in findings))
    if any(f.severity is Severity.CRITICAL for f in findings):
        total = max(total, CRITICAL_FLOOR)
    if total >= DANGEROUS_AT:
        return total, Verdict.DANGEROUS
    if total >= SUSPICIOUS_AT:
        return total, Verdict.SUSPICIOUS
    return total, Verdict.NO_INDICATORS
