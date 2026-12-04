"""Parse unified diffs into the lines a change adds.

Only added lines matter: a secret that a change *removes* is good news, and
context lines were already in the code before the change.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Iterator, Optional

_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DEV_NULL = "/dev/null"


@dataclass(frozen=True)
class AddedLine:
    """One line introduced by a change, located in the new version of the file."""

    path: str
    line_no: int
    text: str


def parse_added_lines(diff_lines: Iterable[str]) -> Iterator[AddedLine]:
    """Yield every added line of a unified diff with its new-file line number.

    Hunk bodies are consumed by the counts in their ``@@`` header rather than
    by guessing from the line prefix, so an added line whose content starts
    with ``++`` is never mistaken for a ``+++`` file header.
    """
    path: Optional[str] = None
    git_style = False
    new_line = old_left = new_left = 0

    for raw in diff_lines:
        line = raw.rstrip("\r\n")

        if old_left > 0 or new_left > 0:
            tag = line[:1]
            if tag == "+":
                if path is not None:
                    yield AddedLine(path, new_line, line[1:])
                new_line += 1
                new_left -= 1
                continue
            if tag == "-":
                old_left -= 1
                continue
            if tag in (" ", ""):  # some tools strip the space of empty context lines
                new_line += 1
                old_left -= 1
                new_left -= 1
                continue
            if tag == "\\":  # "\ No newline at end of file"
                continue
            # Truncated or malformed hunk: drop it and resync on the next header.
            old_left = new_left = 0

        if line.startswith("diff --git "):
            git_style = True
            path = None
        elif line.startswith("+++ "):
            path = _parse_new_path(line[4:], git_style)
        else:
            match = _HUNK_HEADER.match(line)
            if match:
                old_left = int(match.group(1) or 1)
                new_line = int(match.group(2))
                new_left = int(match.group(3) or 1)


def _parse_new_path(spec: str, git_style: bool) -> Optional[str]:
    """Turn the target of a ``+++`` header into a repo path (None if deleted)."""
    spec = spec.split("\t", 1)[0]  # plain `diff -u` appends a timestamp
    if len(spec) >= 2 and spec[0] == spec[-1] == '"':
        spec = spec[1:-1]
    if spec == _DEV_NULL:
        return None
    if git_style and spec.startswith("b/"):
        spec = spec[2:]
    return spec
