"""Detection rules, ordered from most to least specific.

The scanner lets the first rule that claims a span of a line win, so a
vendor-specific rule always takes precedence over the generic heuristics at
the bottom of the list, and one secret is reported once.

Every pattern captures the secret itself in a group named ``secret``.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from enum import IntEnum
from fnmatch import fnmatch
from pathlib import PurePosixPath
from typing import Callable, Iterator, Optional, Tuple


class Confidence(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character; random base62 tokens score around 4+."""
    if not value:
        return 0.0
    size = len(value)
    return -sum(n / size * math.log2(n / size) for n in Counter(value).values())


_PLACEHOLDER_HINTS = (
    "example", "changeme", "change_me", "change-me", "placeholder", "your_", "your-",
    "dummy", "fake", "sample", "redacted", "xxxx", "****", "<", "{", "%(",
)
_PLACEHOLDER_WORDS = {"password", "secret", "token", "none", "null", "true", "false", "undefined"}


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return (
        lowered in _PLACEHOLDER_WORDS
        or len(set(lowered)) <= 2
        or any(hint in lowered for hint in _PLACEHOLDER_HINTS)
    )


def _always(_: str) -> bool:
    return True


def _not_placeholder(value: str) -> bool:
    return not looks_like_placeholder(value)


def _plausible_secret_value(value: str) -> bool:
    """For values assigned to secret-like names: drop templates, paths and URLs."""
    return (
        not looks_like_placeholder(value)
        and not value.startswith(("http://", "https://", "/", "./", "$"))
        and shannon_entropy(value) >= 2.0
    )


def _random_looking(value: str) -> bool:
    """Mixed-case alphanumerics with high entropy; excludes hex hashes and UUIDs."""
    return (
        any(c.islower() for c in value)
        and any(c.isupper() for c in value)
        and any(c.isdigit() for c in value)
        and shannon_entropy(value) >= 4.0
    )


@dataclass(frozen=True)
class Rule:
    id: str
    reason: str
    confidence: Confidence
    pattern: "re.Pattern[str]"
    validate: Callable[[str], bool] = _always
    paths: Optional[Tuple[str, ...]] = None  # file-name globs; None means every file

    def applies_to(self, path: str) -> bool:
        if self.paths is None:
            return True
        name = PurePosixPath(path).name
        return any(fnmatch(name, glob) for glob in self.paths)

    def find(self, text: str) -> Iterator[Tuple[int, int, str]]:
        """Yield ``(start, end, secret)`` for every validated match in ``text``."""
        for match in self.pattern.finditer(text):
            secret = match.group("secret")
            if self.validate(secret):
                yield match.start("secret"), match.end("secret"), secret


def _rule(rule_id, reason, confidence, pattern, **options) -> Rule:
    return Rule(rule_id, reason, confidence, re.compile(pattern), **options)


_SECRET_NAME = (
    r"(?:passw(?:or)?d|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credentials?|auth[_-]?key)"
)
_CONFIG_FILES = (
    ".env", ".env.*", "*.env", "*.ini", "*.cfg", "*.conf", "*.properties",
    "*.yml", "*.yaml", "*.toml", "*.sh", "Dockerfile*",
)

HIGH, MEDIUM, LOW = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW

RULES: Tuple[Rule, ...] = (
    # Vendor formats: distinctive prefixes, very few false positives.
    _rule("private-key", "Private key block", HIGH,
          r"(?P<secret>-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)"),
    _rule("aws-access-key-id", "AWS access key ID", HIGH,
          r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    _rule("aws-secret-access-key", "AWS secret access key", HIGH,
          r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?"
          r"(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
    _rule("github-token", "GitHub token", HIGH,
          r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    _rule("gitlab-token", "GitLab personal access token", HIGH,
          r"\b(?P<secret>glpat-[A-Za-z0-9_-]{20,})"),
    _rule("slack-token", "Slack token", HIGH,
          r"\b(?P<secret>xox[abposr]-[A-Za-z0-9-]{10,})"),
    _rule("slack-webhook", "Slack incoming webhook URL", HIGH,
          r"(?P<secret>https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})"),
    _rule("stripe-secret-key", "Stripe live secret key", HIGH,
          r"\b(?P<secret>[sr]k_live_[A-Za-z0-9]{20,})"),
    _rule("google-api-key", "Google API key", HIGH,
          r"\b(?P<secret>AIza[0-9A-Za-z_-]{35})"),
    _rule("anthropic-api-key", "Anthropic API key", HIGH,
          r"\b(?P<secret>sk-ant-[A-Za-z0-9_-]{32,})"),
    _rule("openai-api-key", "OpenAI-style API key", MEDIUM,
          r"\b(?P<secret>sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})"),
    _rule("jwt", "JSON Web Token", MEDIUM,
          r"\b(?P<secret>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
    _rule("url-credentials", "Password embedded in a URL", MEDIUM,
          r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:(?P<secret>[^\s/:@]+)@",
          validate=_not_placeholder),
    # Generic heuristics: a secret-like name with a literal value.
    _rule("secret-assignment", "Hard-coded value assigned to a secret-like name", MEDIUM,
          rf"(?i){_SECRET_NAME}\w*[\"']?\s*(?:[:=]=?|=>)\s*"
          r"(?P<q>[\"'])(?P<secret>[^\"'\s]{6,})(?P=q)",
          validate=_plausible_secret_value),
    _rule("config-secret", "Secret-like key set in a config file", MEDIUM,
          rf"(?i)^\s*(?:export\s+)?[\w.-]*{_SECRET_NAME}[\w.-]*\s*[:=]\s*"
          r"(?P<secret>[^\s\"'#$(){}\[\]]{6,})\s*$",
          validate=_plausible_secret_value, paths=_CONFIG_FILES),
    # Last resort: any random-looking string literal.
    _rule("high-entropy-string", "High-entropy string literal (possible key or token)", LOW,
          r"[\"'`](?P<secret>[A-Za-z0-9+/=_-]{24,})[\"'`]",
          validate=_random_looking),
)
