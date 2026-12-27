from __future__ import annotations
import json
import re
from typing import Any, Dict
from .messages import describe_finding, verdict_label
from .models import ScanResult

DISCLAIMER = {
    "en": "Static analysis only. 'No indicators detected' does not guarantee a link is safe.",
    "ar": "تحليل ثابت فقط. عدم وجود مؤشرات لا يعني ضمان أن الرابط آمن.",
}
LABELS = {
    "en": {"target": "Target", "host": "Host", "score": "Risk Score", "verdict": "Verdict",
           "findings": "Findings", "none": "None"},
    "ar": {"target": "الرابط", "host": "النطاق", "score": "درجة الخطورة", "verdict": "النتيجة",
           "findings": "المؤشرات المكتشفة", "none": "لا يوجد"},
}

_CTRL = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def _clean(text: Any) -> str:
    return _CTRL.sub("", str(text))


def _md(text: Any) -> str:
    """تهريب النص قبل وضعه في جدول Markdown."""
    return re.sub(r"([\\`*_{}\[\]()<>#+!|~-])", r"\\\1", _clean(text))


def _code(text: Any) -> str:
    """نص داخل علامات ` ` : نمنع خروج المهاجم منها."""
    return _clean(text).replace("`", "'")


def _sorted(result: ScanResult):
    return sorted(result.findings, key=lambda f: -f.points)


def to_dict(result: ScanResult, lang: str = "en") -> Dict[str, Any]:
    return {
        "input": _clean(result.input),
        "normalized": result.normalized,
        "host": result.host,
        "score": result.score,
        "verdict": result.verdict.value,
        "verdict_label": verdict_label(result.verdict, lang),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "points": f.points,
                "mitre": list(f.mitre),
                "description": describe_finding(f, lang),
                "params": f.params,
            }
            for f in _sorted(result)
        ],
        "disclaimer": DISCLAIMER[lang],
    }


def render_json(result: ScanResult, lang: str = "en") -> str:
    return json.dumps(to_dict(result, lang), ensure_ascii=False, indent=2)


def render_text(result: ScanResult, lang: str = "en") -> str:
    L = LABELS[lang]
    lines = [
        f"{L['target']}: {_clean(result.normalized)}",
        f"{L['host']}: {_clean(result.host) or '-'}",
        f"{L['score']}: {result.score}/100",
        f"{L['verdict']}: {verdict_label(result.verdict, lang)} ({result.verdict.value})",
    ]
    if result.findings:
        lines.append(f"\n{L['findings']}:")
        for f in _sorted(result):
            mitre = f" [{' '.join(f.mitre)}]" if f.mitre else ""
            lines.append(
                f"  - [{f.severity.value.upper()}] {f.rule_id} (+{f.points}){mitre}: "
                f"{_clean(describe_finding(f, lang))}"
            )
    else:
        lines.append(f"{L['findings']}: {L['none']}")
    lines.append(f"\n* {DISCLAIMER[lang]}")
    return "\n".join(lines)


def render_markdown(result: ScanResult, lang: str = "en") -> str:
    lines = [
        "# LinkGuard Scan Report",
        "",
        f"- **Input:** `{_code(result.input)}`",
        f"- **Normalized:** `{_code(result.normalized)}`",
        f"- **Host:** `{_code(result.host) or 'N/A'}`",
        f"- **Risk Score:** `{result.score}/100`",
        f"- **Verdict:** **{verdict_label(result.verdict, lang)}** (`{result.verdict.value}`)",
        "",
    ]
    if result.findings:
        lines += [
            "## Findings", "",
            "| Severity | Rule ID | Points | MITRE | Description |",
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
        for f in _sorted(result):
            mitre = ", ".join(f.mitre) if f.mitre else "-"
            lines.append(
                f"| {f.severity.value.upper()} | `{f.rule_id}` | +{f.points} | {mitre} | "
                f"{_md(describe_finding(f, lang))} |"
            )
    else:
        lines.append("_No threat indicators detected._")
    lines += ["", f"> {DISCLAIMER[lang]}"]
    return "\n".join(lines)
