from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .engine import scan
from .models import Verdict
from .parsing import InvalidURLError
from .reporting import render_markdown, render_text, to_dict

_RANK = {Verdict.NO_INDICATORS: 0, Verdict.SUSPICIOUS: 1, Verdict.DANGEROUS: 2}
_FAIL_AT = {"never": None, "suspicious": 1, "dangerous": 2}
EXIT_INVALID = 3  # exit code 2 is reserved for "dangerous"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_INVALID)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="linkguard",
        description="LinkGuard — explainable URL risk analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Analyze one or more URLs statically")
    scan_p.add_argument("urls", nargs="*", help="URL(s) to inspect")
    scan_p.add_argument("-f", "--file", type=Path,
                        help="Text file with one URL per line (# for comments)")
    scan_p.add_argument("--lang", choices=("en", "ar"), default="en",
                        help="Output language for descriptions (default: en)")
    scan_p.add_argument("--format", choices=("text", "json", "md"), default="text",
                        help="Report format (default: text)")
    scan_p.add_argument("-o", "--output", type=Path,
                        help="Optional file path to save the report")
    scan_p.add_argument("--fail-on", choices=tuple(_FAIL_AT), default="never",
                        help="Exit with code 1 (suspicious) or 2 (dangerous) when reached")
    return parser


def _collect_urls(args) -> List[str]:
    urls = list(args.urls)
    if args.file:
        for line in args.file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        urls = _collect_urls(args)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"[!] Cannot read file: {exc}", file=sys.stderr)
        return EXIT_INVALID
    if not urls:
        parser.error("provide at least one URL or --file")

    results, invalid = [], False
    for raw in urls:
        try:
            results.append(scan(raw))
        except InvalidURLError as exc:
            # !r escapes control / bidi characters so they can't hit the terminal
            msg = f"رابط غير صالح {raw!r}: {exc}" if args.lang == "ar" else f"Invalid URL {raw!r}: {exc}"
            print(f"[!] {msg}", file=sys.stderr)
            invalid = True

    if results:
        if args.format == "json":
            data = [to_dict(r, args.lang) for r in results]
            output = json.dumps(data[0] if len(data) == 1 else data, ensure_ascii=False, indent=2)
        elif args.format == "md":
            output = "\n\n---\n\n".join(render_markdown(r, args.lang) for r in results)
        else:
            output = ("\n\n" + "-" * 60 + "\n\n").join(render_text(r, args.lang) for r in results)

        if args.output:
            try:
                args.output.write_text(output + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"[!] Cannot write file: {exc}", file=sys.stderr)
                return EXIT_INVALID
        else:
            print(output)

    if invalid:
        return EXIT_INVALID
    worst = max((_RANK[r.verdict] for r in results), default=0)
    threshold = _FAIL_AT[args.fail_on]
    return worst if threshold is not None and worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
