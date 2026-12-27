from __future__ import annotations
import json
from typing import Any, Dict
from .messages import describe_finding, verdict_label
from .models import ScanResult


def to_dict(result: ScanResult, lang: str = "en") -> Dict[str, Any]:
    return {
        "input": result.input,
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
            for f in result.findings
        ],
    }


def render_json(result: ScanResult, lang: str = "en") -> str:
    return json.dumps(to_dict(result, lang), ensure_ascii=False, indent=2)


def render_text(result: ScanResult, lang: str = "en") -> str:
    lines = [
        f"Target     : {result.normalized}",
        f"Host       : {result.host or '(none)'}",
        f"Risk Score : {result.score}/100",
        f"Verdict    : {verdict_label(result.verdict, lang)} ({result.verdict.value})",
    ]
    if not result.findings:
        lines.append("Findings   : None" if lang == "en" else "المؤشرات   : لا يوجد")
        return "\n".join(lines)

    lines.append("\nFindings:" if lang == "en" else "\nالمؤشرات المكتشفة:")
    for f in result.findings:
        mitre = f" [{' '.join(f.mitre)}]" if f.mitre else ""
        desc = describe_finding(f, lang)
        lines.append(f"  - [{f.severity.value.upper()}] {f.rule_id} (+{f.points}){mitre}: {desc}")
    return "\n".join(lines)


def render_markdown(result: ScanResult, lang: str = "en") -> str:
    lines = [
        "# LinkGuard Scan Report",
        "",
        f"- **Input:** `{result.input}`",
        f"- **Normalized:** `{result.normalized}`",
        f"- **Host:** `{result.host or 'N/A'}`",
        f"- **Risk Score:** `{result.score}/100`",
        f"- **Verdict:** **{verdict_label(result.verdict, lang)}** (`{result.verdict.value}`)",
        "",
    ]
    if not result.findings:
        lines.append("_No threat indicators detected._")
        return "\n".join(lines)

    lines.extend([
        "## Findings",
        "",
        "| Severity | Rule ID | Points | MITRE | Description |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ])
    for f in result.findings:
        mitre = ", ".join(f.mitre) if f.mitre else "-"
        desc = describe_finding(f, lang)
        lines.append(f"| {f.severity.value.upper()} | `{f.rule_id}` | +{f.points} | {mitre} | {desc} |")
    return "\n".join(lines)
