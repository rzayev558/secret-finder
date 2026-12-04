# secret-finder

A small, dependency-free CLI that finds passwords, API keys and tokens
**introduced by a git change**, before they reach a remote.

Used claude-code for creating the project.

```
$ secret-finder --commit HEAD
config/settings.py:12  HIGH    AWS access key ID                                [aws-access-key-id]  AKIA********PD
config/settings.py:13  MEDIUM  Hard-coded value assigned to a secret-like name  [secret-assignment]  ********
deploy/.env:4          MEDIUM  Secret-like key set in a config file             [config-secret]      sk_l********L2

3 potential secrets in 2 files.
False positive? Add 'secret-finder:ignore' as a comment on that line.
```

## Install and run

Requires Python 3.10+ and git. No third-party packages.

```bash
pip install -e .                 # installs the `secret-finder` command
# or, without installing:
PYTHONPATH=src python3 -m secret_finder --help
```

| Input | Command |
|---|---|
| Current changes (staged, unstaged **and untracked** files) | `secret-finder` |
| Only staged changes (pre-commit hook) | `secret-finder --staged` |
| A commit | `secret-finder --commit <hash>` |
| A diff file | `secret-finder --diff change.patch` |
| A diff on stdin | `git diff main... \| secret-finder --diff -` |

Other options: `-C <path>` (run in another repo), `--format json`,
`--min-confidence {low,medium,high}`, `--exclude <glob>` (repeatable).

**Exit codes:** `0` nothing found, `1` secrets found, `2` bad input (unknown
commit, unreadable file, not a git repo). This makes it usable as a git hook:

```bash
# .git/hooks/pre-commit
#!/bin/sh
exec secret-finder --staged
```

## How it works

```
source ──► diff parser ──► rules ──► report
(diff/commit/worktree)  (added lines only)  (specific → generic)  (text/json, redacted)
```

1. **Sources** (`sources.py`) turn every input into a unified diff. Git is
   always called with a fixed output format (`--no-ext-diff`, `--no-textconv`,
   explicit `a/` `b/` prefixes, `core.quotePath=false`) so user config can't
   break parsing. Untracked files are treated as entirely added.
2. **Diff parser** (`diff.py`) keeps only `+` lines and tracks their line
   number in the *new* file. Hunks are read using the line counts in their
   `@@` headers, so an added line whose content starts with `++` is not
   mistaken for a file header. Deleted lines and context lines are ignored.
   A change that removes a secret is a fix, not a leak.
3. **Rules** (`rules.py`) are tried from most to least specific; the first
   rule that claims part of a line wins, so each secret is reported once:
   - **High:** vendor formats with distinctive prefixes: private keys, AWS,
     GitHub, GitLab, Slack, Stripe live keys, Google and Anthropic API keys.
   - **Medium:** OpenAI-style keys, JWTs, passwords in URLs, and literal values
     assigned to names like `password`, `api_key`, `client_secret`. Unquoted
     `KEY=value` is only checked in config-like files (`.env`, YAML, INI…).
   - **Low:** any quoted string that mixes upper/lower case and digits and has
     Shannon entropy ≥ 4 bits/char (catches unknown token formats).

   Generic rules skip obvious placeholders (`changeme`, `<your-key>`,
   `${VAR}`, `xxxx`), env lookups, paths and URLs.
4. **Report** (`report.py`) prints `file:line`, confidence, reason and rule id.
   **The secret itself is never printed**. Output shows only `AKIA********PD`,
   and the raw value is even excluded from `repr()`, so the scanner can't leak
   what it found into CI logs.

Suppress a reviewed false positive with `secret-finder:ignore` anywhere on the
line. Lock files, minified JS, source maps and SVGs are skipped by default.

## Tests

```bash
PYTHONPATH=src python3 -m unittest -v     # or `python -m unittest` after pip install -e .
```

- `tests/test_diff_parser.py`: line numbering across hunks, `++` content
  lines, deleted files, plain (non-git) diffs.
- `tests/test_scanner.py`: detection, placeholders/suppression, config-only
  rules, and that no output format contains the raw secret.
- `tests/test_cli.py`: end-to-end against a temporary git repo: `--commit`,
  working tree incl. untracked files, exit codes.

Fake secrets in the tests are built from pieces (`"AKIA" + "..."`), so the
repo doesn't trip GitHub push protection or its own scanner. CI runs the
tests and then runs `secret-finder` on its own latest commit.

## Where it fails

Being honest about the limits of a regex + entropy approach:

- **Missed secrets (false negatives)**
  - Short or low-entropy passwords not assigned to a telling name
    (`connect("admin", "hunter2")`).
  - Secrets split across lines or string concatenations (the tests do this
    on purpose), or encoded (base64, hex, URL-encoded).
  - Vendor formats not in the rule list; they fall back to the entropy rule
    only if quoted and long enough (≥ 24 chars).
  - Binary files, and untracked files over 1 MiB.
  - Only the given change is scanned, not history. A secret committed
    earlier and removed later is still in `git log`; use a history scanner and
    **rotate the key** in that case.
- **False alarms (false positives)**
  - Names that contain a keyword but hold no secret (`password_hash = "..."`,
    `token_type = "Bearer123"`). <!-- secret-finder:ignore -->
  - High-entropy IDs that aren't secrets (random test fixtures, base64 blobs).
  - Dev-only credentials (`postgres://app:localpass@localhost`) are flagged. <!-- secret-finder:ignore -->
    This is intentional, but noisy.
- **Other**
  - Merge commits are diffed against their first parent only.
  - Findings are not verified against the provider (no network calls), so it
    can't tell a live key from a revoked one.
  - Quoted file paths with octal escapes in *externally supplied* diffs are
    not decoded (git calls made by the tool disable quoting).
