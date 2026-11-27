"""Small dotenv lint command line interface."""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Optional, Sequence

from .dotenv import (
    DEFAULT_DOTENV_MAX_BYTES,
    DEFAULT_DOTENV_MAX_ENTRIES,
    DEFAULT_DOTENV_MAX_KEY_LENGTH,
    DEFAULT_DOTENV_MAX_VALUE_LENGTH,
    load_env_file,
)
from .errors import EnvCageError


def _positive_int(text: str) -> int:
    if re.match(r"^[+-]?[0-9]+$", text) is None:
        raise argparse.ArgumentTypeError("must be an ASCII decimal integer")
    try:
        value = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

    parser = argparse.ArgumentParser(
        prog="pyenvcage",
        description="Check a dotenv file without evaluating or printing values.",
    )
    parser.add_argument("--version", action="version", version="pyenvcage {}".format(__version__))
    subparsers = parser.add_subparsers(dest="command")
    check = subparsers.add_parser("check", aliases=["lint"], help="lint a dotenv file")
    check.add_argument("path", nargs="?", default=".env", help="dotenv path, default .env")
    check.add_argument("--max-bytes", type=_positive_int, default=DEFAULT_DOTENV_MAX_BYTES)
    check.add_argument("--max-entries", type=_positive_int, default=DEFAULT_DOTENV_MAX_ENTRIES)
    check.add_argument("--max-key-length", type=_positive_int, default=DEFAULT_DOTENV_MAX_KEY_LENGTH)
    check.add_argument("--max-value-length", type=_positive_int, default=DEFAULT_DOTENV_MAX_VALUE_LENGTH)
    check.add_argument("--on-duplicate", choices=("error", "first", "last"), default="error")
    check.add_argument("--optional", action="store_true", help="succeed when the file is absent")
    check.add_argument("--no-keys", action="store_true", help="omit key names from the success report")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command not in ("check", "lint"):
        parser.print_help(sys.stderr)
        return 2
    try:
        parsed = load_env_file(
            args.path,
            max_bytes=args.max_bytes,
            max_entries=args.max_entries,
            max_key_length=args.max_key_length,
            max_value_length=args.max_value_length,
            on_duplicate=args.on_duplicate,
            required=not args.optional,
        )
    except EnvCageError as exc:
        detail = {
            "ok": False,
            "code": exc.code,
            "reason": exc.reason,
            "line": exc.line,
            "key": exc.key,
        }
        print("pyenvcage: error: " + json.dumps(detail, sort_keys=True), file=sys.stderr)
        return 3
    report = {
        "ok": True,
        "entries": len(parsed),
        "keys": [] if args.no_keys else sorted(parsed.keys()),
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


__all__ = ["build_parser", "main"]
