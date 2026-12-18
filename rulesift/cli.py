"""Command line: rulesift check <export> [--format ...] [--fail-on high]."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .analyze import SEVERITY_ORDER, analyze, fails
from .model import RuleError
from .readers import load
from .report import to_markdown, write_all


def _mapping(items: list[str]) -> dict[str, str]:
    out = {}
    for item in items or []:
        key, sep, col = item.partition("=")
        if not sep:
            raise RuleError(f"--map expects field=column, got {item!r}")
        out[key.strip()] = col.strip()
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rulesift", description="Review exported firewall and security-group rules.")
    ap.add_argument("--version", action="version", version=f"rulesift {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="analyse a rule export")
    c.add_argument("export", help="CSV export, AWS describe-security-groups JSON, or Azure NSG JSON")
    c.add_argument("--format", choices=["auto", "csv", "aws", "azure"], default="auto")
    c.add_argument("--map", action="append", metavar="FIELD=COLUMN",
                   help="name a CSV column, e.g. --map src='Source Net'")
    c.add_argument("--out", help="folder for firewall_review.md, findings.csv and findings.json")
    c.add_argument("--fail-on", choices=SEVERITY_ORDER[:4],
                   help="exit 1 if any finding is at or above this severity")
    args = ap.parse_args(argv)
    try:
        ruleset = load(args.export, args.format, _mapping(args.map))
    except (OSError, RuleError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = analyze(ruleset)
    if args.out:
        for path in write_all(result, args.out):
            print(f"wrote {path}")
    else:
        print(to_markdown(result))
    if fails(result, args.fail_on):
        print(f"gate failed: findings at or above {args.fail_on}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
