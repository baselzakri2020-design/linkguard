from __future__ import annotations
from typing import Dict, Tuple
from .models import Finding, Verdict

VERDICT_LABELS: Dict[str, Dict[Verdict, str]] = {
    "en": {
        Verdict.NO_INDICATORS: "NO INDICATORS DETECTED",
        Verdict.SUSPICIOUS: "SUSPICIOUS",
        Verdict.DANGEROUS: "DANGEROUS",
    },
    "ar": {
        Verdict.NO_INDICATORS: "لا توجد مؤشرات خطورة",
        Verdict.SUSPICIOUS: "مشبوه",
        Verdict.DANGEROUS: "خطير",
    },
}

RULE_TEXT: Dict[str, Tuple[str, str]] = {
    "LEX_DANGEROUS_SCHEME": (
        "Non-web executable scheme ({scheme}:) can run arbitrary code.",
        "بروتوكول غير ويب ({scheme}:) قد ينفذ أوامر برمجية مباشرة.",
    ),
    "LEX_OBFUSCATED_IP": (
        "Host uses an obfuscated numeric/hex IP address ({host}).",
        "العنوان يستخدم صيغة IP مموهة بالأرقام أو الست عشري ({host}).",
    ),
    "LEX_IP_HOST": (
        "URL points directly to a raw IP address ({host}) instead of a domain.",
        "الرابط يشير مباشرة إلى عنوان IP خام ({host}) بدلاً من اسم نطاق.",
    ),
    "LEX_USERINFO": (
        "Contains '@' userinfo ({userinfo}) to disguise the real host ({host}).",
        "يحتوي على '@' ({userinfo}) لتمويه النطاق الحقيقي ({host}).",
    ),
    "LEX_EXECUTABLE_DOWNLOAD": (
        "Direct link to an executable file extension (.{ext}).",
        "رابط مباشر لتحميل ملف تنفيذي بامتداد (.{ext}).",
    ),
    "LEX_DOUBLE_EXTENSION": (
        "Deceptive double file extension detected ({filename}).",
        "تم اكتشاف امتداد مزدوج خادع للملف ({filename}).",
    ),
    "LEX_SUSPICIOUS_TLD": (
        "Uses a top-level domain (.{tld}) heavily abused in phishing.",
        "يستخدم امتداد نطاق (.{tld}) شائع الاستغلال في التصيد.",
    ),
    "LEX_MANY_SUBDOMAINS": (
        "Excessive subdomain nesting ({count} levels) on {host}.",
        "تعدد مفرط في النطاقات الفرعية ({count} مستويات) في {host}.",
    ),
    "LEX_KEYWORDS_HOST": (
        "Sensitive credential keywords found in hostname: {keywords}.",
        "كلمات حساسة متعلقة بالحسابات في اسم النطاق: {keywords}.",
    ),
    "LEX_REDIRECT_PARAM": (
        "Query parameter '{param}' contains an open redirect URL.",
        "المعامل '{param}' يحتوي على رابط إعادة توجيه خارجي.",
    ),
    "LEX_VERY_LONG_URL": (
        "Unusually long URL ({length} chars) often used to hide payloads.",
        "رابط طويل جداً ({length} حرفاً) يُستخدم غالباً لإخفاء المحتوى.",
    ),
    "LEX_NO_HTTPS": (
        "Unencrypted HTTP connection (no TLS/HTTPS).",
        "اتصال HTTP غير مشفر (بدون HTTPS).",
    ),
    "LEX_LONG_URL": (
        "Long URL ({length} characters).",
        "رابط طويل ({length} حرفاً).",
    ),
    "LEX_NONSTANDARD_PORT": (
        "Uses a non-standard network port ({port}).",
        "يستخدم منفذ شبكة غير قياسي ({port}).",
    ),
    "LEX_KEYWORDS_PATH": (
        "Phishing-related keywords in URL path: {keywords}.",
        "كلمات مرتبطة بالتصيد في مسار الرابط: {keywords}.",
    ),
    "LEX_ENCODED_CHARS": (
        "Heavy percent-encoding ({count} encoded bytes) in URL.",
        "ترميز نسب مئوية مكثف ({count} بايت مرمز) في الرابط.",
    ),
    "LEX_MANY_HYPHENS": (
        "Multiple hyphens ({count}) in registered domain label.",
        "وجود شرطات متعددة ({count}) في اسم النطاق المسجل.",
    ),
    "HOMO_MIXED_SCRIPT": (
        "Mixed Unicode scripts ({scripts}) in label '{label}' (IDN homograph).",
        "خلط أبجديات مختلفة ({scripts}) في '{label}' (هجوم تشابه الأحرف).",
    ),
    "HOMO_WHOLE_SCRIPT": (
        "Non-Latin label '{label}' visually mimics '{skeleton}'.",
        "النطاق '{label}' مكتوب بأبجدية غير لاتينية ويحاكي بصرياً '{skeleton}'.",
    ),
    "HOMO_PUNYCODE": (
        "Internationalized Punycode domain decoded as '{unicode_host}'.",
        "نطاق دولي مرمز (Punycode) فُك ترميزه إلى '{unicode_host}'.",
    ),
    "HOMO_IDN": (
        "Internationalized domain name using {scripts} script (often legitimate, but verify it).",
        "نطاق دولي مكتوب بأبجدية {scripts} (غالباً مشروع، لكن تأكد منه).",
    ),
    "BRAND_TYPOSQUAT": (
        "Domain '{domain}' is a lookalike/typosquat of {brand} ({legit}).",
        "النطاق '{domain}' ينتحل أو يحاكي كتابة {brand} ({legit}).",
    ),
    "BRAND_IN_SUBDOMAIN": (
        "Brand '{brand}' appears in subdomain '{label}' of unrelated domain '{domain}'.",
        "اسم '{brand}' موضوع في النطاق الفرعي '{label}' لنطاق غير رسمي '{domain}'.",
    ),
    "BRAND_IN_DOMAIN": (
        "Brand '{brand}' embedded inside unofficial domain '{domain}'.",
        "اسم '{brand}' مدمج داخل نطاق غير رسمي '{domain}'.",
    ),
    "BRAND_RISKY_TLD": (
        "Brand '{brand}' registered under high-risk TLD '{domain}'.",
        "اسم '{brand}' مسجل تحت امتداد عالي الخطورة '{domain}'.",
    ),
    "SHORTENER": (
        "URL shortener ({host}) hides the final destination.",
        "خدمة اختصار روابط ({host}) تخفي الوجهة النهائية.",
    ),
}


def describe_finding(finding: Finding, lang: str = "en") -> str:
    pair = RULE_TEXT.get(finding.rule_id)
    if not pair:
        return f"{finding.rule_id}: {finding.params}"
    template = pair[1] if lang == "ar" else pair[0]
    return template.format(**finding.params)


def verdict_label(verdict: Verdict, lang: str = "en") -> str:
    table = VERDICT_LABELS.get(lang, VERDICT_LABELS["en"])
    return table[verdict]
