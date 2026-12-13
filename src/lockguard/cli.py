"""lockguard command line interface."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .audit import audit, diff
from .model import RULES
from .parsers import parse_tree
from .report import fails, render_html, render_json, render_markdown, render_sarif, render_text, use_color


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lockguard", description="Supply-chain review for dependency manifests and lockfiles "
                                "(npm, PyPI, Cargo, Go). Use --base to review only what a pull request changes.")
    p.add_argument("path", nargs="?", default=".", help="project root (default: .)")
    p.add_argument("--base", metavar="GIT_REF", help="diff mode: only report risks introduced since this ref (e.g. origin/main)")
    p.add_argument("-f", "--format", choices=["text", "json", "markdown", "html", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write report to file")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "never"], default="high",
                   help="exit 1 when a finding at or above this severity exists (default: high)")
    p.add_argument("--allow", action="append", default=[], metavar="PKG", help="trust a package name (repeatable)")
    p.add_argument("--deep", action="store_true", help="also typosquat-check transitive lockfile packages")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--version", action="version", version=f"lockguard {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for rid, (name, desc) in RULES.items():
            print(f"{rid}  {name:<26} {desc}")
        return 0
    if not os.path.isdir(args.path):
        print(f"lockguard: not a directory: {args.path}", file=sys.stderr)
        return 2
    changes = None
    try:
        if args.base:
            inv, findings, changes = diff(args.path, args.base, args.allow, args.deep)
        else:
            inv = parse_tree(args.path)
            findings = audit(inv, args.allow, args.deep)
    except ValueError as exc:
        print(f"lockguard: {exc}", file=sys.stderr)
        return 2
    if args.format == "text":
        text = render_text(inv, findings, changes, color=not args.no_color and not args.output and use_color(), base=args.base)
    elif args.format == "json":
        text = render_json(inv, findings, changes)
    elif args.format == "markdown":
        text = render_markdown(inv, findings, changes, base=args.base)
    elif args.format == "html":
        text = render_html(inv, findings, changes)
    else:
        text = render_sarif(inv, findings, changes)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 1 if fails(findings, args.fail_on) else 0
