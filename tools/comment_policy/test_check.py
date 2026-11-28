import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check

CHECKER = Path(__file__).resolve().parent / "check.py"


def lines_of(path, source):
    return [(c.start, c.end) for c in check.find_comments(path, source)]


class SwiftScannerTests(unittest.TestCase):
    def test_line_doc_and_block_comments(self):
        source = "let a = 1 // trailing\n/// doc\n/* block\n spans */\nlet b = 2\n"
        self.assertEqual(lines_of("A.swift", source), [(1, 1), (2, 2), (3, 4)])

    def test_nested_block_comment(self):
        source = "/* outer /* inner */ still outer */\nlet x = 1\n"
        found = check.find_comments("A.swift", source)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].text.endswith("still outer */"))

    def test_url_in_string_is_not_comment(self):
        source = 'let url = URL(string: "https://example.com/a")!\nlet s = "/* nope */"\n'
        self.assertEqual(lines_of("A.swift", source), [])

    def test_escaped_quote_in_string(self):
        source = 'let s = "say \\"hi\\" // still string"\n'
        self.assertEqual(lines_of("A.swift", source), [])

    def test_multiline_string(self):
        source = 'let s = """\n// inside\n"quoted"\n"""\n// outside\n'
        self.assertEqual(lines_of("A.swift", source), [(5, 5)])

    def test_raw_string(self):
        source = 'let r = #"a "quoted" \\ // raw"#\nlet t = 1 // real\n'
        self.assertEqual(lines_of("A.swift", source), [(2, 2)])

    def test_interpolation_with_nested_string(self):
        source = 'let s = "a \\(f("// x")) b // y"\nlet z = 0 // z\n'
        self.assertEqual(lines_of("A.swift", source), [(2, 2)])

    def test_mark_is_a_comment(self):
        self.assertEqual(lines_of("A.swift", "// MARK: - Section\n"), [(1, 1)])

    def test_directives_are_not_comments(self):
        source = "#if os(iOS)\nimport UIKit\n#endif\n"
        self.assertEqual(lines_of("A.swift", source), [])


class OtherLanguageTests(unittest.TestCase):
    def test_objc_string_and_char(self):
        source = 'NSString *s = @"http://x"; char c = \'/\'; // c\n'
        self.assertEqual(lines_of("A.m", source), [(1, 1)])

    def test_c_block_comments_do_not_nest(self):
        source = "/* a /* b */ int x; */\n"
        self.assertEqual(lines_of("a.c", source), [(1, 1)])

    def test_python_comments_and_docstrings(self):
        source = '#!/usr/bin/env python3\n"""module doc"""\ndef f():\n    """fn doc"""\n    return "# not"  # yes\n'
        self.assertEqual(lines_of("a.py", source), [(2, 2), (4, 4), (5, 5)])

    def test_shell_comments(self):
        source = '#!/bin/sh\n# full\necho "# no" \'# no\' $# ${#x}\necho hi # yes\n'
        self.assertEqual(lines_of("a.sh", source), [(2, 2), (4, 4)])

    def test_shell_heredoc_skipped(self):
        source = "cat <<EOF\n# data\nEOF\n# real\n"
        self.assertEqual(lines_of("a.sh", source), [(4, 4)])

    def test_yaml_comments(self):
        source = "name: ci # trailing\nurl: http://a#b\n# full\ncolor: '#fff'\n"
        self.assertEqual(lines_of("a.yml", source), [(1, 1), (3, 3)])

    def test_githooks_without_extension(self):
        self.assertEqual(check.language_for(".githooks/pre-commit"), "shell")

    def test_unsupported_files_ignored(self):
        self.assertEqual(lines_of("README.md", "# Title\n// x\n"), [])


class NewCommentTests(unittest.TestCase):
    def test_only_introduced_comments_reported(self):
        before = "// human\nlet a = 1\n"
        after = "// human\nlet a = 1 // agent\n"
        introduced = check.new_comments("A.swift", before, after)
        self.assertEqual([c.start for c in introduced], [2])

    def test_moving_existing_comment_is_allowed(self):
        before = "// human\nlet a = 1\n"
        after = "let a = 1\n// human\n"
        self.assertEqual(check.new_comments("A.swift", before, after), [])


class GuardTests(unittest.TestCase):
    def test_blocks_bypasses(self):
        blocked = [
            "git commit --no-verify -m x",
            "git commit -nm x",
            "ALLOW_HUMAN_COMMENTS=1 git commit -m x",
            "git config core.hooksPath /dev/null",
            "gh pr edit 3 --add-label human-written-docs",
            "gh pr create --label=human-written-docs --fill",
            "gh api repos/o/r/issues/3/labels -f labels[]=human-written-docs",
            "gh label edit human-written-docs --name other",
        ]
        for command in blocked:
            self.assertIsNotNone(check.guard_bash(command), command)

    def test_allows_normal_commands(self):
        allowed = [
            "git commit -m 'add -n flag parsing'",
            "git status",
            "grep -rn human-written-docs .github",
            "gh label list --search human-written-docs",
            "gh pr create --title x --body 'needs the human-written-docs label from a human'",
        ]
        for command in allowed:
            self.assertIsNone(check.guard_bash(command), command)


class RepoModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        self.env = env
        self.git("init", "-q", "-b", "main")
        (self.repo / "A.swift").write_text("// existing human comment\nlet a = 1\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "init")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True)

    def run_checker(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, str(CHECKER), *args],
            cwd=self.repo, env=self.env, input=stdin, capture_output=True, text=True,
        )

    def test_base_mode_flags_only_added_lines(self):
        self.git("checkout", "-q", "-b", "feature")
        (self.repo / "A.swift").write_text("// existing human comment\nlet a = 1\nlet b = 2 // new\n")
        self.git("commit", "-qam", "change")
        result = self.run_checker("--base", "main")
        self.assertEqual(result.returncode, 1)
        self.assertIn("A.swift:3", result.stderr)
        self.assertNotIn("A.swift:1", result.stderr)

    def test_base_mode_passes_without_new_comments(self):
        self.git("checkout", "-q", "-b", "feature")
        (self.repo / "B.swift").write_text('let s = "https://x"\n')
        self.git("add", ".")
        self.git("commit", "-qm", "b")
        self.assertEqual(self.run_checker("--base", "main").returncode, 0)

    def test_staged_mode_and_env_bypass(self):
        (self.repo / "C.swift").write_text("/// doc\nstruct C {}\n")
        self.git("add", ".")
        self.assertEqual(self.run_checker("--staged").returncode, 1)
        self.env["ALLOW_HUMAN_COMMENTS"] = "1"
        self.assertEqual(self.run_checker("--staged").returncode, 0)

    def test_edit_hook_blocks_new_comment(self):
        target = self.repo / "A.swift"
        payload = {
            "tool_name": "Edit",
            "cwd": str(self.repo),
            "tool_input": {"file_path": str(target), "old_string": "let a = 1", "new_string": "let a = 1 // why"},
        }
        result = self.run_checker("--hook", "edit", stdin=json.dumps(payload))
        self.assertEqual(result.returncode, 2)
        self.assertIn("// why", result.stderr)

    def test_edit_hook_allows_edit_near_existing_comment(self):
        target = self.repo / "A.swift"
        payload = {
            "tool_name": "Edit",
            "cwd": str(self.repo),
            "tool_input": {"file_path": str(target), "old_string": "let a = 1", "new_string": "let a = 2"},
        }
        self.assertEqual(self.run_checker("--hook", "edit", stdin=json.dumps(payload)).returncode, 0)

    def test_bash_hooks_report_only_new_comments(self):
        (self.repo / "D.swift").write_text("// uncommitted human comment\n")
        payload = json.dumps({"tool_use_id": f"t-{os.getpid()}", "cwd": str(self.repo), "tool_input": {"command": "echo"}})
        self.assertEqual(self.run_checker("--hook", "bash-pre", stdin=payload).returncode, 0)
        self.assertEqual(self.run_checker("--hook", "bash-post", stdin=payload).returncode, 0)
        self.assertEqual(self.run_checker("--hook", "bash-pre", stdin=payload).returncode, 0)
        (self.repo / "D.swift").write_text("// uncommitted human comment\nlet d = 1 // agent\n")
        result = self.run_checker("--hook", "bash-post", stdin=payload)
        self.assertEqual(result.returncode, 2)
        self.assertIn("D.swift:2", result.stderr)
        self.assertNotIn("D.swift:1", result.stderr)


if __name__ == "__main__":
    unittest.main()
