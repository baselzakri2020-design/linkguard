from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Tuple


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    # عمداً ما نكتب "safe": ما في أداة تضمن أن الرابط آمن
    NO_INDICATORS = "no_indicators"
    SUSPICIOUS = "suspicious"
    DANGEROUS = "dangerous"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    points: int
    mitre: Tuple[str, ...] = ()
    params: Dict[str, Any] = field(default_factory=dict, compare=False)


@dataclass
class ScanResult:
    input: str
    normalized: str
    host: str
    score: int
    verdict: Verdict
    findings: List[Finding]
