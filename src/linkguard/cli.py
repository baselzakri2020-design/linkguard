from __future__ import annotations
import argparse
import sys
from pathlib import Path
from typing import List, Optional
from .engine import scan
from .parsing import InvalidURLError
from .reporting import render_json, render_markdown, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linkguard",
        description="LinkGuard — Offline & Sandboxed URL Threat Analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Analyze a target URL statically")
    scan_p.add_argument("url", help="URL to inspect")
    scan_p.add_argument(
        "--lang",
        choices=("en", "ar"),
        default="en",
        help="Output language for descriptions (default: en)",
    )
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "md"),
        default="text",
        help="Report format (default: text)",
    )
    scan_p.add_argument(
        "-o", "--output",
        type=Path,
        help="Optional file path to save the report",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            result = scan(args.url)
        except InvalidURLError as exc:
            msg = f"رابط غير صالح: {exc}" if args.lang == "ar" else f"Invalid URL: {exc}"
            print(f"[!] {msg}", file=sys.stderr)
            return 2

        if args.format == "json":
            output = render_json(result, args.lang)
        elif args.format == "md":
            output = render_markdown(result, args.lang)
        else:
            output = render_text(result, args.lang)

        if args.output:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
