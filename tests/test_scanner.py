import unittest

from secret_finder.diff import AddedLine
from secret_finder.report import render_json, render_text
from secret_finder.rules import Confidence
from secret_finder.scanner import scan

# Fake credentials, assembled from pieces so this file itself is not a leak.
AWS_KEY_ID = "AKIA" + "Q3VJ7ZB2XK4MW8PD"
DB_PASSWORD = "Tr0u" + "b4dor&3horse"


def lines(path, *texts):
    return [AddedLine(path, number, text) for number, text in enumerate(texts, 1)]


class ScanTest(unittest.TestCase):
    def test_finds_vendor_key_and_hardcoded_password(self):
        findings = scan(lines(
            "settings.py",
            "DEBUG = False",
            f'AWS_ACCESS_KEY_ID = "{AWS_KEY_ID}"',
            f'db_password = "{DB_PASSWORD}"',
        ))
        self.assertEqual(
            [(f.line, f.rule_id, f.confidence) for f in findings],
            [
                (2, "aws-access-key-id", Confidence.HIGH),
                (3, "secret-assignment", Confidence.MEDIUM),
            ],
        )

    def test_ignores_placeholders_env_lookups_and_suppressed_lines(self):
        findings = scan(lines(
            "settings.py",
            'password = "changeme"',
            'api_key = "<your-api-key>"',
            'token = os.environ["API_TOKEN"]',
            f'PASSWORD = "{DB_PASSWORD}"  # secret-finder:ignore',
        ))
        self.assertEqual(findings, [])

    def test_unquoted_assignments_only_count_in_config_files(self):
        line = f"DB_PASSWORD={DB_PASSWORD}"
        self.assertEqual([f.rule_id for f in scan(lines(".env", line))], ["config-secret"])
        self.assertEqual(scan(lines("main.py", line)), [])

    def test_output_never_contains_the_secret(self):
        findings = scan(lines("a.py", f'key = "{AWS_KEY_ID}"', f'password = "{DB_PASSWORD}"'))
        self.assertEqual(len(findings), 2)
        for rendered in (render_text(findings), render_json(findings), repr(findings)):
            self.assertNotIn(AWS_KEY_ID, rendered)
            self.assertNotIn(DB_PASSWORD, rendered)


if __name__ == "__main__":
    unittest.main()
