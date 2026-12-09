"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .compare import Verdict
from .config import ConfigError, load
from .drafts import write_drafts
from .engine import ScanError, Scanner
from .report import to_json, to_sarif, to_table

NOTICE = "Only scan systems you own or have written permission to test."

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bola-probe",
        description="Test an API for broken object-level authorization (BOLA / IDOR). " + NOTICE,
    )
    p.add_argument("config", help="path to a YAML scan configuration")
    p.add_argument("--json", metavar="FILE", help="also write findings as JSON to FILE ('-' for stdout only)")
    p.add_argument(
        "--sarif",
        metavar="FILE",
        help="also write vulnerable and review findings as SARIF 2.1.0 (for GitHub code scanning)",
    )
    p.add_argument(
        "--drafts",
        metavar="DIR",
        help="write a Markdown report draft for each vulnerable finding into DIR",
    )
    p.add_argument("--delay", type=float, default=0.2, help="seconds between requests (default: 0.2)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    p.add_argument(
        "--fail-on",
        choices=["vulnerable", "review", "never"],
        default="vulnerable",
        help="exit with status 1 when this verdict (or worse) is found (default: vulnerable)",
    )
    p.add_argument(
        "--allow-unsafe-methods",
        action="store_true",
        help="permit methods other than GET/HEAD/OPTIONS (these may modify data)",
    )
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load(args.config, allow_unsafe_methods=args.allow_unsafe_methods)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_ERROR

    print(NOTICE, file=sys.stderr)
    try:
        with Scanner(cfg, delay=args.delay, timeout=args.timeout) as scanner:
            findings = list(scanner.run())
    except ScanError as e:
        print(f"scan error: {e}", file=sys.stderr)
        return EXIT_ERROR

    if args.json == "-":
        print(to_json(findings))
    else:
        print(to_table(findings, color=not args.no_color and sys.stdout.isatty()))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(to_json(findings) + "\n")
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            fh.write(to_sarif(findings, config_path=args.config, version=__version__) + "\n")
    if args.drafts:
        written = write_drafts(findings, cfg, args.drafts)
        if written and args.json != "-":
            print(f"\nwrote {len(written)} report draft(s) to {args.drafts}/", file=sys.stderr)

    failing = {
        "vulnerable": {Verdict.VULNERABLE},
        "review": {Verdict.VULNERABLE, Verdict.REVIEW},
        "never": set(),
    }
    return EXIT_FINDINGS if any(f.verdict in failing[args.fail_on] for f in findings) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
