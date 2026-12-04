"""Where the change comes from: a diff file, a commit, or the working tree."""

from __future__ import annotations

import subprocess
import sys
from itertools import chain
from pathlib import Path
from typing import Iterator, List

from .diff import AddedLine, parse_added_lines

# Git's well-known empty tree: lets us diff a repository that has no commits yet.
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

# Pin the output format so user config (diff.noprefix, external diff tools,
# colour, textconv filters) cannot change what we parse.
_DIFF_OPTIONS = [
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--unified=0",
    "--src-prefix=a/",
    "--dst-prefix=b/",
]

_MAX_UNTRACKED_BYTES = 1024 * 1024


class SourceError(Exception):
    """The requested change could not be read."""


def from_diff_file(path: str) -> Iterator[AddedLine]:
    """Read a unified diff from ``path``, or from stdin when ``path`` is ``-``."""
    if path == "-":
        return parse_added_lines(sys.stdin.read().splitlines())
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise SourceError(f"cannot read diff file {path!r}: {exc.strerror}") from exc
    return parse_added_lines(text.splitlines())


def from_commit(rev: str, repo: str = ".") -> Iterator[AddedLine]:
    """The lines added by a single commit (merges: compared to the first parent)."""
    commit = _resolve_commit(rev, repo)
    output = _git(repo, "show", "--format=", "--diff-merges=first-parent", *_DIFF_OPTIONS, commit)
    return parse_added_lines(output.splitlines())


def from_worktree(repo: str = ".", staged_only: bool = False) -> Iterator[AddedLine]:
    """Uncommitted changes: staged + unstaged edits and untracked files.

    With ``staged_only`` only the index is scanned, which is what a
    pre-commit hook wants.
    """
    root = _git(repo, "rev-parse", "--show-toplevel").strip()
    base = "HEAD" if _git_ok(root, "rev-parse", "--verify", "--quiet", "HEAD") else _EMPTY_TREE

    diff_args = ["diff", *_DIFF_OPTIONS] + (["--cached"] if staged_only else []) + [base]
    tracked = parse_added_lines(_git(root, *diff_args).splitlines())
    if staged_only:
        return tracked
    return chain(tracked, _untracked_lines(root))


def _untracked_lines(root: str) -> Iterator[AddedLine]:
    """Untracked, non-ignored files are new in their entirety."""
    listing = _git(root, "ls-files", "--others", "--exclude-standard", "-z")
    for rel_path in filter(None, listing.split("\0")):
        file = Path(root, rel_path)
        try:
            if file.stat().st_size > _MAX_UNTRACKED_BYTES:
                continue
            data = file.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8192]:  # binary file
            continue
        for number, text in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            yield AddedLine(rel_path, number, text)


def _resolve_commit(rev: str, repo: str) -> str:
    if rev.startswith("-"):
        raise SourceError(f"invalid revision {rev!r}")
    try:
        return _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").strip()
    except SourceError:
        raise SourceError(f"{rev!r} is not a commit in {repo!r}") from None


def _run_git(repo: str, args: List[str]) -> subprocess.CompletedProcess:
    cmd = ["git", "-C", repo, "-c", "core.quotePath=false", *args]
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
        )
    except FileNotFoundError:
        raise SourceError("git is not installed or not on PATH") from None


def _git(repo: str, *args: str) -> str:
    proc = _run_git(repo, list(args))
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise SourceError(f"git {args[0]} failed: {detail}")
    return proc.stdout


def _git_ok(repo: str, *args: str) -> bool:
    return _run_git(repo, list(args)).returncode == 0
