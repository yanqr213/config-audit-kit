from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .models import ConfigAuditError, RuleValidationError, ScanOptions
from .reporters import render_json, render_markdown
from .rules import EXPLANATIONS, load_rules, rules_template, validate_rules
from .scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return command_scan(args)
        if args.command == "init-rules":
            return command_init_rules(args)
        if args.command == "validate-rules":
            return command_validate_rules(args)
        if args.command == "explain":
            return command_explain(args)
    except ConfigAuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="config-audit", description="Audit configuration files for risky defaults and security smells.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory.")
    scan.add_argument("path", nargs="?", default=".", help="File or directory to scan.")
    scan.add_argument("--rules", type=Path, help="Path to JSON rules file.")
    scan.add_argument("--format", choices=("json", "markdown"), default="json", help="Report format.")
    scan.add_argument("--output", type=Path, help="Write report to a file instead of stdout.")
    scan.add_argument("--required-key", action="append", default=[], help="Required config key. Can be repeated.")
    scan.add_argument("--include", action="append", default=[], help="Glob pattern to include. Can be repeated.")
    scan.add_argument("--exclude", action="append", default=[], help="Glob pattern or directory name to exclude. Can be repeated.")
    scan.add_argument("--max-file-size", type=int, default=1_000_000, help="Maximum file size in bytes.")
    scan.add_argument("--fail-on", choices=("none", "medium", "high", "critical"), default="none", help="Exit 1 when findings at or above severity exist.")

    init = sub.add_parser("init-rules", help="Write a starter rules file.")
    init.add_argument("--output", type=Path, default=Path("config-audit-rules.json"), help="Rules file path.")
    init.add_argument("--force", action="store_true", help="Overwrite existing file.")

    validate = sub.add_parser("validate-rules", help="Validate a rules file.")
    validate.add_argument("rules", type=Path, help="Rules file path.")

    explain = sub.add_parser("explain", help="Explain a rule id.")
    explain.add_argument("rule_id", nargs="?", help="Rule id to explain. Omit to list rule ids.")
    return parser


def command_scan(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    options = ScanOptions(
        required_keys=tuple(args.required_key),
        include=tuple(args.include),
        exclude=tuple(args.exclude),
        max_file_size=args.max_file_size,
    )
    report = scan_path(Path(args.path), rules, options)
    rendered = render_markdown(report) if args.format == "markdown" else render_json(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    if args.fail_on != "none" and _has_at_least(report, args.fail_on):
        return 1
    return 0


def command_init_rules(args: argparse.Namespace) -> int:
    if args.output.exists() and not args.force:
        raise ConfigAuditError(f"{args.output} already exists; pass --force to overwrite.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rules_template(), encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


def command_validate_rules(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    validate_rules(rules)
    print("Rules file is valid.")
    return 0


def command_explain(args: argparse.Namespace) -> int:
    if not args.rule_id:
        for rule_id in sorted(EXPLANATIONS):
            print(rule_id)
        return 0
    explanation = EXPLANATIONS.get(args.rule_id)
    if not explanation:
        raise RuleValidationError(f"Unknown rule id: {args.rule_id}")
    print(f"{args.rule_id}: {explanation}")
    return 0


def _has_at_least(report: dict[str, object], threshold: str) -> bool:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    minimum = order[threshold]
    for finding in report["findings"]:  # type: ignore[index]
        if order.get(finding["severity"], 0) >= minimum:
            return True
    return False


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
