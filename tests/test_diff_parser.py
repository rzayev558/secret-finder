import unittest

from secret_finder.diff import AddedLine, parse_added_lines

DIFF = """\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1,3 +1,4 @@
 import os
-OLD = 1
+NEW = 2
++++ content that looks like a file header
 print(NEW)
@@ -20,0 +22 @@ def main():
+late = True
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
--- a/gone.txt
+++ /dev/null
@@ -1 +0,0 @@
-this line was deleted
"""


class ParseAddedLinesTest(unittest.TestCase):
    def test_reports_only_added_lines_with_new_file_line_numbers(self):
        self.assertEqual(
            list(parse_added_lines(DIFF.splitlines())),
            [
                AddedLine("app.py", 2, "NEW = 2"),
                AddedLine("app.py", 3, "+++ content that looks like a file header"),
                AddedLine("app.py", 22, "late = True"),
            ],
        )

    def test_plain_diff_keeps_paths_and_drops_timestamps(self):
        plain = [
            "--- notes.txt\t2024-01-01 10:00:00",
            "+++ notes.txt\t2024-01-02 10:00:00",
            "@@ -0,0 +1 @@",
            "+hello",
        ]
        self.assertEqual(list(parse_added_lines(plain)), [AddedLine("notes.txt", 1, "hello")])


if __name__ == "__main__":
    unittest.main()
