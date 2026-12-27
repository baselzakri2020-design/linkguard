from linkguard.parsing import InvalidURLError, parse_url


def test_adds_scheme_when_missing():
    p = parse_url("example.com/path")
    assert p.assumed_scheme and p.scheme == "http" and p.host == "example.com"


def test_userinfo_trick_uses_real_host():
    p = parse_url("http://paypal.com@evil.example/x")
    assert p.host == "evil.example" and p.userinfo == "paypal.com"


def test_registered_domain_and_multipart_suffix():
    p = parse_url("https://a.b.stc.com.sa/x")
    assert p.registered_domain == "stc.com.sa" and p.subdomain == "a.b"


def test_obfuscated_ip():
    p = parse_url("http://3232235777/")
    assert p.is_ip and p.obfuscated_ip


def test_punycode_decoding():
    assert parse_url("https://xn--pple-43d.com").unicode_host == "\u0430pple.com"


def test_non_web_scheme_has_no_host():
    p = parse_url("javascript:alert(1)")
    assert p.scheme == "javascript" and p.host == ""


def test_invalid_input():
    for bad in ("", "   ", "http://"):
        try:
            parse_url(bad)
        except InvalidURLError:
            continue
        raise AssertionError(bad)
