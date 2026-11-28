#!/usr/bin/env python3
import argparse
import ast
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tokenize
from collections import Counter
from dataclasses import dataclass

BYPASS_LABEL = "human-written-docs"
BYPASS_ENV = "ALLOW_HUMAN_COMMENTS"

SWIFT_EXTS = {".swift"}
C_EXTS = {".c", ".h", ".m", ".mm", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".metal"}
PY_EXTS = {".py"}
HASH_EXTS = {".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".rb"}
SHELL_EXTS = {".sh", ".bash", ".zsh"}
HASH_NAMES = {"Makefile", "Podfile", "Gemfile", "Fastfile", "Appfile", "Brewfile", "Dangerfile"}
SHELL_DIRS = {".githooks"}

EXCLUDED_DIRS = {
    ".git", "Pods", "Carthage", ".build", "DerivedData", "node_modules",
    ".swiftpm", "SourcePackages", "vendor", "__pycache__",
}


@dataclass(frozen=True)
class Comment:
    path: str
    start: int
    end: int
    text: str

    def key(self):
        return " ".join(self.text.split())


def language_for(path):
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    if ext in SWIFT_EXTS:
        return "swift"
    if ext in C_EXTS:
        return "c"
    if ext in PY_EXTS:
        return "python"
    if ext in HASH_EXTS or name in HASH_NAMES:
        return "shell" if ext in SHELL_EXTS else "hash"
    parent = os.path.basename(os.path.dirname(path))
    if parent in SHELL_DIRS and not ext:
        return "shell"
    return None


def is_excluded(path):
    parts = path.replace("\\", "/").split("/")
    return any(p in EXCLUDED_DIRS for p in parts[:-1])


def scan_c_family(source, swift):
    comments = []
    n = len(source)
    i = 0
    line = 1
    stack = []

    def advance(count):
        nonlocal i, line
        line += source.count("\n", i, i + count)
        i += count

    def read_block_comment():
        start_i, start_line = i, line
        advance(2)
        depth = 1
        while i < n and depth:
            if source.startswith("*/", i):
                depth -= 1
                advance(2)
            elif swift and source.startswith("/*", i):
                depth += 1
                advance(2)
            else:
                advance(1)
        comments.append((start_line, line, source[start_i:i]))

    def read_line_comment():
        start_i, start_line = i, line
        end = source.find("\n", i)
        end = n if end == -1 else end
        advance(end - i)
        comments.append((start_line, start_line, source[start_i:i]))

    while i < n:
        ch = source[i]
        if stack and stack[-1]["kind"] == "string":
            frame = stack[-1]
            hashes = frame["hashes"]
            closing = frame["quote"] + "#" * hashes
            if source.startswith(closing, i):
                advance(len(closing))
                stack.pop()
                continue
            if ch == "\\" and source.startswith("#" * hashes, i + 1):
                after = i + 1 + hashes
                if swift and after < n and source[after] == "(":
                    advance(hashes + 2)
                    stack.append({"kind": "interp", "depth": 1})
                    continue
                advance(min(hashes + 2, n - i))
                continue
            if ch == "\n" and not frame["multiline"]:
                stack.pop()
            advance(1)
            continue

        if stack and stack[-1]["kind"] == "interp":
            if ch == "(":
                stack[-1]["depth"] += 1
            elif ch == ")":
                stack[-1]["depth"] -= 1
                if stack[-1]["depth"] == 0:
                    stack.pop()
                    advance(1)
                    continue

        if source.startswith("//", i):
            read_line_comment()
            continue
        if source.startswith("/*", i):
            read_block_comment()
            continue

        if swift and ch == "#":
            j = i
            while j < n and source[j] == "#":
                j += 1
            hashes = j - i
            if source.startswith('"""', j):
                advance(hashes + 3)
                stack.append({"kind": "string", "quote": '"""', "hashes": hashes, "multiline": True})
                continue
            if j < n and source[j] == '"':
                advance(hashes + 1)
                stack.append({"kind": "string", "quote": '"', "hashes": hashes, "multiline": False})
                continue
            if j < n and source[j] == "/":
                closing = "/" + "#" * hashes
                end = source.find(closing, j + 1)
                end = n if end == -1 else end + len(closing)
                advance(end - i)
                continue
            advance(1)
            continue

        if swift and source.startswith('"""', i):
            advance(3)
            stack.append({"kind": "string", "quote": '"""', "hashes": 0, "multiline": True})
            continue
        if ch == '"':
            advance(1)
            stack.append({"kind": "string", "quote": '"', "hashes": 0, "multiline": False})
            continue
        if not swift and ch == "'":
            advance(1)
            stack.append({"kind": "string", "quote": "'", "hashes": 0, "multiline": False})
            continue
        advance(1)
    return comments


def scan_python(source):
    comments = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        tokens = []
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        if tok.start[0] == 1 and tok.string.startswith("#!"):
            continue
        comments.append((tok.start[0], tok.end[0], tok.string))
    try:
        tree = ast.parse(source)
    except SyntaxError:
        tree = None
    if tree is not None:
        owners = [tree] + [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        for owner in owners:
            body = getattr(owner, "body", [])
            if not body:
                continue
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                comments.append((first.lineno, first.end_lineno, first.value.value))
    return comments


QUOTE_OPENERS = set(" \t:[{,=($")
HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def scan_hash(source, shell):
    comments = []
    heredoc_end = None
    for lineno, raw in enumerate(source.splitlines(), start=1):
        if heredoc_end is not None:
            if raw.strip() == heredoc_end:
                heredoc_end = None
            continue
        if lineno == 1 and raw.startswith("#!"):
            continue
        quote = None
        idx = 0
        while idx < len(raw):
            ch = raw[idx]
            prev = raw[idx - 1] if idx else ""
            if quote:
                if ch == "\\" and quote == '"':
                    idx += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in ("'", '"') and (idx == 0 or prev in QUOTE_OPENERS):
                quote = ch
            elif ch == "#" and (idx == 0 or prev in (" ", "\t")):
                comments.append((lineno, lineno, raw[idx:]))
                break
            idx += 1
        if shell:
            match = HEREDOC_RE.search(raw)
            if match:
                heredoc_end = match.group(2)
    return comments


def find_comments(path, source):
    lang = language_for(path)
    if lang is None:
        return []
    if lang == "swift":
        raw = scan_c_family(source, swift=True)
    elif lang == "c":
        raw = scan_c_family(source, swift=False)
    elif lang == "python":
        raw = scan_python(source)
    else:
        raw = scan_hash(source, shell=(lang == "shell"))
    return sorted(
        {Comment(path, s, e, t.rstrip()) for s, e, t in raw},
        key=lambda c: (c.start, c.end),
    )


def git(*args, check=True):
    result = subprocess.run(
        ["git", *args], capture_output=True, text=True, check=False
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def repo_root():
    return git("rev-parse", "--show-toplevel").stdout.strip()


def has_head():
    return git("rev-parse", "--verify", "--quiet", "HEAD", check=False).returncode == 0


def blob_text(spec):
    result = git("show", spec, check=False)
    return result.stdout if result.returncode == 0 else None


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (FileNotFoundError, IsADirectoryError):
        return None


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines(diff_args):
    result = git("diff", "--unified=0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", *diff_args)
    added = {}
    current = None
    for line in result.stdout.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            current = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            if current is not None:
                added.setdefault(current, set())
            continue
        match = HUNK_RE.match(line)
        if match and current is not None:
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            added[current].update(range(start, start + count))
    return added


def comments_on_lines(path, source, lines):
    return [
        c for c in find_comments(path, source)
        if any(ln in lines for ln in range(c.start, c.end + 1))
    ]


def untracked_files():
    out = git("ls-files", "--others", "--exclude-standard", "-z").stdout
    return [p for p in out.split("\0") if p]


def tracked_files():
    out = git("ls-files", "-z").stdout
    return [p for p in out.split("\0") if p]


def collect_base(base):
    merge_base = git("merge-base", base, "HEAD").stdout.strip()
    findings = []
    for path, lines in added_lines([f"{merge_base}...HEAD"]).items():
        if is_excluded(path) or language_for(path) is None:
            continue
        source = blob_text(f"HEAD:{path}")
        if source is not None:
            findings += comments_on_lines(path, source, lines)
    return findings


def collect_staged():
    findings = []
    if has_head():
        changed = added_lines(["--cached"])
    else:
        out = git("ls-files", "--cached", "-z").stdout
        changed = {p: None for p in out.split("\0") if p}
    for path, lines in changed.items():
        if is_excluded(path) or language_for(path) is None:
            continue
        source = blob_text(f":{path}")
        if source is None:
            continue
        if lines is None:
            findings += find_comments(path, source)
        else:
            findings += comments_on_lines(path, source, lines)
    return findings


def collect_worktree():
    findings = []
    changed = added_lines(["HEAD"]) if has_head() else {p: None for p in tracked_files()}
    for path in untracked_files():
        changed[path] = None
    for path, lines in changed.items():
        if is_excluded(path) or language_for(path) is None:
            continue
        source = read_file(path)
        if source is None:
            continue
        if lines is None:
            findings += find_comments(path, source)
        else:
            findings += comments_on_lines(path, source, lines)
    return findings


def collect_paths(paths):
    targets = []
    for entry in paths:
        if os.path.isdir(entry):
            for root, dirs, files in os.walk(entry):
                dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
                targets += [os.path.join(root, f) for f in files]
        else:
            targets.append(entry)
    findings = []
    for path in targets:
        if is_excluded(path) or language_for(path) is None:
            continue
        source = read_file(path)
        if source is not None:
            findings += find_comments(os.path.normpath(path), source)
    return findings


def preview(text, limit=100):
    first = text.strip().splitlines()[0] if text.strip() else ""
    return first if len(first) <= limit else first[: limit - 3] + "..."


POLICY_MESSAGE = (
    "Comment policy: code comments and docstrings may only be written by a human. "
    "Remove the comments listed above. Express intent through naming, types, and tests instead. "
    "Do not try to bypass this check."
)


def report(findings, github, warn_only):
    for c in findings:
        location = f"{c.path}:{c.start}" if c.start == c.end else f"{c.path}:{c.start}-{c.end}"
        if github:
            level = "warning" if warn_only else "error"
            print(f"::{level} file={c.path},line={c.start},endLine={c.end},title=Comment not allowed::{preview(c.text)}")
        print(f"{location}: {preview(c.text)}", file=sys.stderr if not github else sys.stdout)


def multiset(path, source):
    if source is None:
        return Counter()
    return Counter(c.key() for c in find_comments(path, source))


def new_comments(path, before, after):
    baseline = multiset(path, before)
    introduced = []
    for c in find_comments(path, after) if after is not None else []:
        if baseline[c.key()] > 0:
            baseline[c.key()] -= 1
        else:
            introduced.append(c)
    return introduced


def apply_edit(content, old, new, replace_all):
    if not old:
        return new
    if old not in content:
        return None
    return content.replace(old, new) if replace_all else content.replace(old, new, 1)


def hook_edit(payload):
    tool = payload.get("tool_name", "")
    data = payload.get("tool_input") or {}
    path = data.get("file_path") or ""
    if not path or language_for(path) is None or is_excluded(path):
        return 0
    before = read_file(path)
    if tool == "Write":
        after = data.get("content", "")
    elif tool == "Edit":
        after = apply_edit(before or "", data.get("old_string", ""), data.get("new_string", ""), data.get("replace_all", False))
    elif tool == "MultiEdit":
        after = before or ""
        for edit in data.get("edits") or []:
            after = apply_edit(after, edit.get("old_string", ""), edit.get("new_string", ""), edit.get("replace_all", False))
            if after is None:
                break
    else:
        return 0
    if after is None:
        return 0
    introduced = new_comments(path, before, after)
    if not introduced:
        return 0
    rel = os.path.relpath(path, payload.get("cwd") or os.getcwd())
    lines = [f"{rel}:{c.start}: {preview(c.text)}" for c in introduced]
    print("Blocked: this edit adds code comments.\n" + "\n".join(lines) + "\n" + POLICY_MESSAGE, file=sys.stderr)
    return 2


GUARD_PATTERNS = [
    (re.compile(r"--no-verify\b"), "skipping git hooks with --no-verify"),
    (re.compile(BYPASS_ENV), f"setting {BYPASS_ENV}"),
    (re.compile(r"core\.hooksPath"), "changing core.hooksPath"),
]
COMMIT_VALUE_FLAGS = set("mFCct")
SHELL_OPERATORS = {";", "&&", "||", "|", "&", "(", ")"}


def shell_tokens(command):
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def touches_bypass_label(command):
    if BYPASS_LABEL not in command:
        return False
    if re.search(r"/labels\b", command):
        return True
    tokens = shell_tokens(command)
    if tokens is None:
        return bool(re.search(r"\blabel\b|--(add-)?label", command))
    for idx, token in enumerate(tokens):
        following = tokens[idx + 1] if idx + 1 < len(tokens) else ""
        if token in ("--add-label", "--label", "-l") and BYPASS_LABEL in following:
            return True
        if token.startswith(("--add-label=", "--label=")) and BYPASS_LABEL in token:
            return True
        action = tokens[idx + 2] if idx + 2 < len(tokens) else ""
        if token == "gh" and following == "label" and action in ("create", "edit", "delete", "clone"):
            return True
    return False


def commit_skips_hooks(command):
    tokens = shell_tokens(command)
    if tokens is None:
        return bool(re.search(r"\bcommit\b.*\s-[A-Za-z]*n", command))
    in_commit = False
    skip_next = False
    for token in tokens:
        if token in SHELL_OPERATORS:
            in_commit = False
            skip_next = False
            continue
        if skip_next:
            skip_next = False
            continue
        if not in_commit:
            in_commit = token == "commit"
            continue
        if token.startswith("--"):
            skip_next = "=" not in token and token in ("--message", "--file", "--author", "--date", "--template", "--reuse-message", "--reedit-message")
            continue
        if token.startswith("-") and len(token) > 1:
            for idx, flag in enumerate(token[1:], start=1):
                if flag == "n":
                    return True
                if flag in COMMIT_VALUE_FLAGS:
                    skip_next = idx == len(token) - 1
                    break
    return False


def guard_bash(command):
    for pattern, reason in GUARD_PATTERNS:
        if pattern.search(command):
            return reason
    if commit_skips_hooks(command):
        return "skipping git hooks with git commit -n"
    if touches_bypass_label(command):
        return f"applying or changing the {BYPASS_LABEL} label, which is reserved for the human owner"
    return None


def snapshot_dir():
    path = os.path.join(tempfile.gettempdir(), "claude-comment-policy")
    os.makedirs(path, exist_ok=True)
    return path


def snapshot_path(payload):
    key = payload.get("tool_use_id") or payload.get("session_id") or "default"
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", key)
    return os.path.join(snapshot_dir(), f"{safe}.json")


def dirty_files():
    files = set(untracked_files())
    if has_head():
        out = git("diff", "--name-only", "-z", "HEAD").stdout
        files.update(p for p in out.split("\0") if p)
    else:
        files.update(tracked_files())
    return {p for p in files if language_for(p) is not None and not is_excluded(p)}


def comment_snapshot():
    return {path: list(multiset(path, read_file(path)).elements()) for path in dirty_files()}


def hook_bash_pre(payload):
    command = (payload.get("tool_input") or {}).get("command", "")
    reason = guard_bash(command)
    if reason:
        print(f"Blocked: {reason} is not allowed for agents. Comments and docs are human-only, and their checks must not be bypassed.", file=sys.stderr)
        return 2
    try:
        os.chdir(repo_root())
        with open(snapshot_path(payload), "w", encoding="utf-8") as handle:
            json.dump(comment_snapshot(), handle)
    except (RuntimeError, OSError):
        pass
    return 0


def hook_bash_post(payload):
    try:
        os.chdir(repo_root())
    except RuntimeError:
        return 0
    snap_file = snapshot_path(payload)
    try:
        with open(snap_file, encoding="utf-8") as handle:
            snapshot = json.load(handle)
        os.remove(snap_file)
    except (OSError, ValueError):
        return 0
    introduced = []
    for path in sorted(dirty_files()):
        current = read_file(path)
        if current is None:
            continue
        if path in snapshot:
            baseline = Counter(snapshot[path])
        else:
            baseline = multiset(path, blob_text(f"HEAD:{path}") if has_head() else None)
        for c in find_comments(path, current):
            if baseline[c.key()] > 0:
                baseline[c.key()] -= 1
            else:
                introduced.append(c)
    if not introduced:
        return 0
    lines = [f"{c.path}:{c.start}: {preview(c.text)}" for c in introduced]
    print("That command added code comments.\n" + "\n".join(lines) + "\n" + POLICY_MESSAGE, file=sys.stderr)
    return 2


def run_hook(kind):
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    handlers = {"edit": hook_edit, "bash-pre": hook_bash_pre, "bash-post": hook_bash_post}
    return handlers[kind](payload)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reject code comments that were not written by a human.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--base", help="check lines added since the merge base with this ref")
    mode.add_argument("--staged", action="store_true", help="check lines added in the index")
    mode.add_argument("--worktree", action="store_true", help="check lines added in the working tree and untracked files")
    mode.add_argument("--hook", choices=["edit", "bash-pre", "bash-post"], help="run as a Claude Code hook")
    parser.add_argument("--github", action="store_true", help="emit GitHub Actions annotations")
    parser.add_argument("--warn-only", action="store_true", help="report findings without failing")
    parser.add_argument("paths", nargs="*", help="files or directories to scan in full")
    args = parser.parse_args(argv)

    if args.hook:
        return run_hook(args.hook)

    if args.staged and os.environ.get(BYPASS_ENV) == "1":
        print(f"{BYPASS_ENV}=1 set: skipping the comment check for this commit.", file=sys.stderr)
        return 0

    if not args.paths:
        os.chdir(repo_root())
    if args.base:
        findings = collect_base(args.base)
    elif args.staged:
        findings = collect_staged()
    elif args.worktree:
        findings = collect_worktree()
    else:
        findings = collect_paths(args.paths or ["."])

    if not findings:
        return 0
    report(findings, args.github, args.warn_only)
    if args.warn_only:
        print(f"{len(findings)} comment(s) found; not failing because of --warn-only.")
        return 0
    print(f"\n{len(findings)} comment(s) found. {POLICY_MESSAGE}", file=sys.stderr)
    if args.staged:
        print(f"If you wrote these yourself, commit with {BYPASS_ENV}=1.", file=sys.stderr)
    if args.base:
        print(f"If a human wrote these, add the '{BYPASS_LABEL}' label to the pull request.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
