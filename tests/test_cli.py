"""End-to-end tests against a throwaway git repository."""

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from secret_finder.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main

GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"


class CliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.git("init", "-q")
        self.write("README.md", "# demo\n")
        self.commit("initial")

    def git(self, *args):
        subprocess.run(
            ["git", "-c", "user.name=test", "-c", "user.email=test@example.com",
             "-c", "commit.gpgsign=false", *args],
            cwd=self.repo, check=True, capture_output=True,
        )

    def write(self, name, content):
        (self.repo / name).write_text(content)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["-C", str(self.repo), *args])
        return code, out.getvalue(), err.getvalue()

    def test_commit_mode_reports_file_line_and_reason(self):
        self.write("deploy.py", f'import os\n\nGH_TOKEN = "{GITHUB_TOKEN}"\n')
        self.commit("add deploy script")

        code, out, _ = self.run_cli("--commit", "HEAD", "--format", "json")

        self.assertEqual(code, EXIT_FINDINGS)
        [finding] = json.loads(out)["findings"]
        self.assertEqual(
            (finding["file"], finding["line"], finding["rule"]),
            ("deploy.py", 3, "github-token"),
        )

    def test_worktree_mode_includes_untracked_files_and_clean_tree_exits_zero(self):
        self.assertEqual(self.run_cli()[0], EXIT_CLEAN)

        self.write(".env", "DEBUG=1\nSTRIPE_SECRET=" + "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2\n")
        code, out, _ = self.run_cli()

        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn(".env:2", out)
        self.assertIn("Stripe live secret key", out)

    def test_unknown_commit_is_an_input_error(self):
        code, _, err = self.run_cli("--commit", "does-not-exist")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not a commit", err)


if __name__ == "__main__":
    unittest.main()
