from linkguard import Verdict, scan


def ids(url):
    return {f.rule_id for f in scan(url).findings}


def test_clean_known_site():
    r = scan("https://www.google.com/search?q=cats")
    assert r.verdict is Verdict.NO_INDICATORS and r.score == 0


def test_legit_login_page_not_flagged():
    assert scan("https://github.com/login").verdict is Verdict.NO_INDICATORS


def test_classic_phishing_url():
    r = scan("http://paypal-secure-login.tk/verify/account")
    assert r.verdict is Verdict.DANGEROUS
    assert {"BRAND_IN_DOMAIN", "LEX_SUSPICIOUS_TLD", "LEX_NO_HTTPS"} <= {f.rule_id for f in r.findings}


def test_typosquatting_variants():
    for url in ("https://paypa1.com", "https://gooogle.com", "https://rnicrosoft.com",
                "https://amaz0n.com", "https://faceb00k.com"):
        assert "BRAND_TYPOSQUAT" in ids(url), url


def test_official_domains_not_flagged():
    for url in ("https://www.paypal.com", "https://absher.sa",
                "https://www.alrajhibank.com.sa", "https://mail.google.com"):
        assert not any(i.startswith("BRAND_") for i in ids(url)), url


def test_brand_in_subdomain():
    assert "BRAND_IN_SUBDOMAIN" in ids("https://paypal.com.account-check.example")


def test_userinfo_is_dangerous():
    assert scan("http://paypal.com@evil.example/").verdict is Verdict.DANGEROUS


def test_homograph_mixed_script():
    assert "HOMO_MIXED_SCRIPT" in ids("https://\u0430pple.com")


def test_homograph_whole_script():
    assert "HOMO_WHOLE_SCRIPT" in ids("https://\u0430\u0440\u0440\u04cf\u0435.com")


def test_arabic_idn_is_informational_only():
    r = scan("https://\u0645\u062b\u0627\u0644.\u0627\u0644\u0633\u0639\u0648\u062f\u064a\u0629")
    assert r.verdict is Verdict.NO_INDICATORS
    assert "HOMO_IDN" in {f.rule_id for f in r.findings}


def test_obfuscated_ip_and_exe():
    r = scan("http://3232235777/invoice.pdf.exe")
    assert r.verdict is Verdict.DANGEROUS
    assert {"LEX_OBFUSCATED_IP", "LEX_DOUBLE_EXTENSION"} <= {f.rule_id for f in r.findings}


def test_dangerous_scheme_is_critical():
    r = scan("javascript:alert(document.cookie)")
    assert r.verdict is Verdict.DANGEROUS and r.score >= 70


def test_shortener_flagged():
    assert "SHORTENER" in ids("https://bit.ly/3xYz")


def test_redirect_param():
    assert "LEX_REDIRECT_PARAM" in ids("https://example.com/go?url=http://evil.example")


def test_score_is_capped():
    assert scan("http://\u0430pple-login.tk@3232235777/a.pdf.exe").score <= 100
