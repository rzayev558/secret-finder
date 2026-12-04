"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .report import RENDERERS
from .rules import Confidence
from .scanner import scan
from .sources import SourceError, from_commit, from_diff_file, from_worktree

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

_EXAMPLES = """\
examples:
  secret-finder                        scan uncommitted changes (incl. untracked files)
  secret-finder --staged               scan only what is about to be committed
  secret-finder --commit HEAD~2        scan the change introduced by one commit
  secret-finder --diff change.patch    scan a diff file
  git diff main | secret-finder -d -   scan a diff from stdin

exit codes: 0 = nothing found, 1 = secrets found, 2 = usage or input error
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-finder",
        description="Find passwords, keys and tokens introduced by a git change.",
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-d", "--diff", metavar="FILE",
                        help="unified diff to scan; '-' reads stdin")
    source.add_argument("-c", "--commit", metavar="REV",
                        help="scan the change introduced by this commit")
    source.add_argument("--staged", action="store_true",
                        help="scan staged changes only (for pre-commit hooks)")
    parser.add_argument("-C", dest="repo", default=".", metavar="PATH",
                        help="run as if started in PATH, like git -C (default: .)")
    parser.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text",
                        help="output format (default: text)")
    parser.add_argument("--min-confidence", default="low",
                        choices=[level.name.lower() for level in Confidence],
                        help="hide findings below this confidence (default: low)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip files matching GLOB; repeatable")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.diff:
            lines = from_diff_file(args.diff)
        elif args.commit:
            lines = from_commit(args.commit, args.repo)
        else:
            lines = from_worktree(args.repo, staged_only=args.staged)
        findings = scan(
            lines,
            min_confidence=Confidence[args.min_confidence.upper()],
            exclude=args.exclude,
        )
    except SourceError as exc:
        print(f"secret-finder: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(RENDERERS[args.format](findings))
    return EXIT_FINDINGS if findings else EXIT_CLEAN
