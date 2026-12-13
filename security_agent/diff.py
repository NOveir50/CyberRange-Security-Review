"""Find which files and which lines a pull request changed."""
from __future__ import annotations

import re
import subprocess

# Git's well-known empty tree: diffing against it treats every line as new.
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Map each changed file to the set of line numbers added or modified in the new version."""
    changed: dict[str, set[int]] = {}
    current = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = None if path == "/dev/null" else path[2:] if path.startswith("b/") else path
            if current:
                changed.setdefault(current, set())
            continue
        m = HUNK.match(line)
        if m and current:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            changed[current].update(range(start, start + count))
    return changed


def changed_lines(base: str, head: str, repo_root: str = ".") -> dict[str, set[int]]:
    """Run git diff base...head with no context lines and parse the result."""
    if base == EMPTY_TREE:
        cmd = ["git", "diff", "--unified=0", "--no-color", base, head]
    else:
        cmd = ["git", "diff", "--unified=0", "--no-color", f"{base}...{head}"]
    out = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=True)
    return parse_unified_diff(out.stdout)
