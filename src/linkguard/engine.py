from __future__ import annotations

from .analyzers import brand, homograph, lexical, shortener
from .models import ScanResult
from .parsing import parse_url
from .scoring import compute

ANALYZERS = (lexical.analyze, homograph.analyze, brand.analyze, shortener.analyze)


def scan(raw_url: str) -> ScanResult:
    parsed = parse_url(raw_url)
    findings = [f for analyzer in ANALYZERS for f in analyzer(parsed)]
    score, verdict = compute(findings)
    return ScanResult(input=parsed.raw, normalized=parsed.normalized,
                      host=parsed.unicode_host or parsed.host,
                      score=score, verdict=verdict, findings=findings)
