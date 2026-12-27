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
    assert main(["scan", "http://"]) == 2
