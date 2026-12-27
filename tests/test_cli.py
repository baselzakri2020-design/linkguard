import json
from linkguard.cli import main


def test_cli_text_arabic(capsys):
    rc = main(["scan", "https://paypa1.com", "--lang", "ar"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "BRAND_TYPOSQUAT" in out
    assert "ينتحل أو يحاكي" in out


def test_cli_json_format(capsys):
    rc = main(["scan", "http://3232235777/invoice.pdf.exe", "--format", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "dangerous"
    assert data["score"] >= 70


def test_cli_markdown_output_file(tmp_path):
    report_file = tmp_path / "report.md"
    rc = main(["scan", "https://www.google.com", "--format", "md", "-o", str(report_file)])
    assert rc == 0
    content = report_file.read_text(encoding="utf-8")
    assert "# LinkGuard Scan Report" in content


def test_cli_invalid_url_returns_2():
    assert main(["scan", "http://"]) == 3


def test_multiple_urls_json(capsys):
    assert main(["scan", "https://google.com", "https://paypa1.com", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [d["verdict"] for d in data] == ["no_indicators", "dangerous"]


def test_file_input_skips_comments_and_blanks(tmp_path, capsys):
    f = tmp_path / "urls.txt"
    f.write_text("# list\nhttps://google.com\n\nhttps://paypa1.com\n", encoding="utf-8")
    assert main(["scan", "-f", str(f), "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2


def test_fail_on_exit_codes():
    assert main(["scan", "https://paypa1.com", "--fail-on", "dangerous"]) == 2
    assert main(["scan", "http://bit.ly/x", "--fail-on", "suspicious"]) == 1
    assert main(["scan", "https://google.com", "--fail-on", "suspicious"]) == 0


def test_missing_file_returns_3():
    assert main(["scan", "-f", "/nonexistent/urls.txt"]) == 3


def test_no_input_exits_3():
    try:
        main(["scan"])
    except SystemExit as exc:
        assert exc.code == 3
    else:
        raise AssertionError("expected SystemExit")
