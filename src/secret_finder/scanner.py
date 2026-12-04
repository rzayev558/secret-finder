"""Run the rules over added lines and collect findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import PurePosixPath
from typing import Iterable, Iterator, List, Sequence, Tuple

from .diff import AddedLine
from .rules import RULES, Confidence, Rule

SUPPRESS_MARKER = "secret-finder:ignore"

# Generated files full of hashes that look random but are not secrets.
DEFAULT_EXCLUDES = (
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "Cargo.lock", "composer.lock", "go.sum", "*.min.js", "*.map", "*.svg",
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule_id: str
    reason: str
    confidence: Confidence
    # Kept out of repr() so the raw secret never ends up in logs or tracebacks.
    secret: str = field(repr=False, compare=False)

    @property
    def redacted(self) -> str:
        return redact(self.secret)


def redact(secret: str) -> str:
    """Enough of the value to recognise it, never enough to use it."""
    if len(secret) < 16:
        return "*" * 8
    return f"{secret[:4]}{'*' * 8}{secret[-2:]}"


def scan(
    lines: Iterable[AddedLine],
    min_confidence: Confidence = Confidence.LOW,
    exclude: Sequence[str] = (),
) -> List[Finding]:
    """Return findings sorted by file and line."""
    rules = [rule for rule in RULES if rule.confidence >= min_confidence]
    globs = (*DEFAULT_EXCLUDES, *exclude)
    findings: List[Finding] = []
    for added in lines:
        if SUPPRESS_MARKER in added.text or _is_excluded(added.path, globs):
            continue
        findings.extend(_scan_line(added, rules))
    return sorted(findings, key=lambda f: (f.path, f.line))


def _scan_line(added: AddedLine, rules: Sequence[Rule]) -> Iterator[Finding]:
    claimed: List[Tuple[int, int]] = []
    for rule in rules:
        if not rule.applies_to(added.path):
            continue
        for start, end, secret in rule.find(added.text):
            if any(start < c_end and c_start < end for c_start, c_end in claimed):
                continue  # already reported by a more specific rule
            claimed.append((start, end))
            yield Finding(added.path, added.line_no, rule.id, rule.reason, rule.confidence, secret)


def _is_excluded(path: str, globs: Sequence[str]) -> bool:
    name = PurePosixPath(path).name
    return any(fnmatch(path, glob) or fnmatch(name, glob) for glob in globs)
