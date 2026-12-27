from linkguard import scan
from linkguard.messages import RULE_TEXT
from linkguard.reporting import render_markdown, render_text
from linkguard.rules import RULES


def test_every_rule_has_bilingual_text():
    assert set(RULES) == set(RULE_TEXT)
    for rule_id, (en, ar) in RULE_TEXT.items():
        assert en.strip() and ar.strip(), rule_id


def test_all_messages_render():
    urls = ["http://paypal-secure-login.tk/verify/account", "https://paypa1.com",
            "http://3232235777/a.pdf.exe", "https://xn--pple-43d.com", "http://x.com@evil.example",
            "https://bit.ly/a", "javascript:alert(1)", "http://a.b.c.d.example.com:8080/?u=http://e.x",
            "https://\u0645\u062b\u0627\u0644.\u0627\u0644\u0633\u0639\u0648\u062f\u064a\u0629",
            "https://a-b-c-d-e.example.com/" + "%41" * 12, "https://paypal.tk"]
    for u in urls:
        for lang in ("en", "ar"):
            assert render_text(scan(u), lang)
            assert render_markdown(scan(u), lang)


def test_markdown_escapes_pipe_and_control_chars():
    out = render_markdown(scan("http://evil.example/a|b.pdf.exe"), "en")
    assert "a\\|b.pdf.exe" in out
    out = render_markdown(scan("http://evil.example/\x1b[31mx"), "en")
    assert "\x1b" not in out


def test_reports_include_disclaimer():
    assert "does not guarantee" in render_text(scan("https://google.com"), "en")
    assert "لا يعني ضمان" in render_text(scan("https://google.com"), "ar")
