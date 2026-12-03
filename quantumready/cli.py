"""Command-line interface: ``quantumready scan <path | github-url>``."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from quantumready import __version__
from quantumready.github import GitHubError, clone, parse_github_target
from quantumready.inventory import build_inventory
from quantumready.report import render_console, render_html, render_markdown
from quantumready.rules import RISK_LEVELS, RISK_ORDER, RULES
from quantumready.scanner import ScanOptions, Scanner

EXIT_OK, EXIT_THRESHOLD, EXIT_ERROR = 0, 1, 2


def _write(path: str, content: str) -> None:
    if path == "-":
        sys.stdout.write(content if content.endswith("\n") else content + "\n")
        return
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")


def _render(fmt: str, inventory: dict) -> str:
    if fmt == "json":
        return json.dumps(inventory, indent=2, ensure_ascii=False)
    if fmt == "markdown":
        return render_markdown(inventory)
    if fmt == "html":
        return render_html(inventory)
    return render_console(inventory)


def cmd_scan(args: argparse.Namespace) -> int:
    options = ScanOptions(include_docs=args.include_docs, exclude=args.exclude or (),
                          use_ignore_file=not args.no_ignore_file, downgrade_tests=not args.full_risk_tests)
    scanner = Scanner(options=options)

    try:
        gh = parse_github_target(args.target)
    except GitHubError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if gh:
        if not args.quiet:
            print(f"Cloning {gh.url}{'@' + gh.ref if gh.ref else ''} …", file=sys.stderr)
        with tempfile.TemporaryDirectory(prefix="quantumready-") as tmp:
            checkout = str(Path(tmp) / gh.repo)
            try:
                commit = clone(gh, checkout)
            except GitHubError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_ERROR
            result = scanner.scan(checkout)
        target = {"type": "github", "source": gh.url, "ref": gh.ref, "commit": commit}
        target = {k: v for k, v in target.items() if v}
    else:
        path = Path(args.target).expanduser()
        if not path.exists():
            print(f"error: {args.target} is neither an existing path nor a GitHub repository URL", file=sys.stderr)
            return EXIT_ERROR
        result = scanner.scan(path)
        target = {"type": "local", "source": args.target}

    inventory = build_inventory(result, target)

    stdout_used = False
    for fmt, dest in (("json", args.json), ("markdown", args.markdown), ("html", args.html)):
        if dest:
            _write(dest, _render(fmt, inventory))
            stdout_used = stdout_used or dest == "-"
    if not args.quiet and not stdout_used:
        _write("-", _render(args.format, inventory))
        for fmt, dest in (("JSON", args.json), ("Markdown", args.markdown), ("HTML", args.html)):
            if dest:
                print(f"  {fmt} report written to {dest}", file=sys.stderr)

    if args.fail_on != "none":
        threshold = RISK_ORDER[args.fail_on]
        if any(RISK_ORDER[f.risk] >= threshold for f in result.findings):
            return EXIT_THRESHOLD
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps([rule.to_dict() for rule in RULES], indent=2))
        return EXIT_OK
    for rule in RULES:
        langs = ",".join(sorted(rule.languages)) if rule.languages else "*"
        print(f"{rule.id:<12} {rule.risk:<9} {rule.algorithm:<14} {rule.title}  [{langs}]")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="quantumready",
        description="Discover, assess and plan the migration of cryptography to the post-quantum era.",
    )
    parser.add_argument("--version", action="version", version=f"quantumready {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a local path or a GitHub repository")
    scan.add_argument("target", help="local path, https://github.com/owner/repo[/tree/ref] or gh:owner/repo[@ref]")
    scan.add_argument("--format", choices=("text", "json", "markdown", "html"), default="text",
                      help="format printed to stdout (default: text)")
    scan.add_argument("--json", metavar="FILE", help="write the JSON inventory to FILE ('-' for stdout)")
    scan.add_argument("--markdown", "--md", metavar="FILE", help="write a Markdown report to FILE")
    scan.add_argument("--html", metavar="FILE", help="write an HTML report to FILE")
    scan.add_argument("--fail-on", choices=("none",) + RISK_LEVELS[1:], default="none",
                      help="exit with status 1 if any finding is at or above this risk (for CI)")
    scan.add_argument("--exclude", action="append", metavar="GLOB", help="exclude paths matching GLOB (repeatable)")
    scan.add_argument("--include-docs", action="store_true", help="also scan Markdown / text documentation")
    scan.add_argument("--full-risk-tests", action="store_true",
                      help="keep full risk for findings in test code and fixtures (lowered to 'low' by default)")
    scan.add_argument("--no-ignore-file", action="store_true", help="ignore .quantumreadyignore")
    scan.add_argument("-q", "--quiet", action="store_true", help="print nothing to stdout unless asked with '-'")
    scan.set_defaults(func=cmd_scan)

    rules = sub.add_parser("rules", help="list detection rules")
    rules.add_argument("--json", action="store_true", help="output rules as JSON")
    rules.set_defaults(func=cmd_rules)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return EXIT_ERROR
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
