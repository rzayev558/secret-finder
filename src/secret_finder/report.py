"""Render findings for humans (text) or machines (JSON)."""

from __future__ import annotations

import json
from typing import Sequence

from .scanner import SUPPRESS_MARKER, Finding


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def render_text(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No secrets found."
    locations = [f"{f.path}:{f.line}" for f in findings]
    width = max(map(len, locations))
    rows = [
        f"{loc:<{width}}  {f.confidence.name:<6}  {f.reason}  [{f.rule_id}]  {f.redacted}"
        for loc, f in zip(locations, findings)
    ]
    files = len({f.path for f in findings})
    rows += [
        "",
        f"{_plural(len(findings), 'potential secret')} in {_plural(files, 'file')}.",
        f"False positive? Add '{SUPPRESS_MARKER}' as a comment on that line.",
    ]
    return "\n".join(rows)


def render_json(findings: Sequence[Finding]) -> str:
    payload = {
        "count": len(findings),
        "findings": [
            {
                "file": f.path,
                "line": f.line,
                "rule": f.rule_id,
                "reason": f.reason,
                "confidence": f.confidence.name.lower(),
                "match": f.redacted,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


RENDERERS = {"text": render_text, "json": render_json}
