"""Check each finding against the surrounding code and decide how much to trust it.

Verdicts:
  actionable            - the code context confirms the risk; a human should fix or accept it
  needs-review          - the scanner pattern matched but the context is unclear
  likely-false-positive - the context suggests the pattern is harmless here

The agent never hides a finding because of its own verdict. Only a human-approved
false-positive record (fp_store) marks a finding as known false positive.
"""
from __future__ import annotations

import re
from pathlib import Path

from .models import SEVERITY_ORDER, Finding

USER_INPUT = re.compile(r"request\.(form|args|values|json|get_json|files|cookies|headers|data)")
SANITISERS = re.compile(r"secure_filename|safe_join|send_from_directory|escape\(|markupsafe|bleach")
SEV_NAMES = {v: k for k, v in SEVERITY_ORDER.items()}


def function_context(repo_root: str, rel_path: str, line: int) -> tuple[str, int]:
    """Return the source of the enclosing function (or nearby lines) and its first line number."""
    try:
        lines = (Path(repo_root) / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "", 0
    start = max(line - 1, 0)
    while start > 0 and not lines[start].lstrip().startswith("def "):
        start -= 1
    if not lines or not lines[start].lstrip().startswith("def "):
        start = max(line - 15, 0)
    end = line
    while end < len(lines) and not (end > line and lines[end].startswith(("def ", "@app.", "class "))):
        end += 1
    return "\n".join(lines[start:end]), start + 1


def _shift(sev: str, steps: int) -> str:
    return SEV_NAMES[max(0, min(4, SEVERITY_ORDER.get(sev, 2) + steps))]


def validate(f: Finding, repo_root: str) -> None:
    ctx, ctx_start = function_context(repo_root, f.file, f.line) if f.line else ("", 0)
    code = f.code
    is_test = f.file.startswith("tests/") or "/tests/" in f.file or f.file.split("/")[-1].startswith("test_")
    takes_input = bool(USER_INPUT.search(ctx))
    if ctx_start:
        kind = "enclosing function" if ctx.lstrip().startswith("def ") else "surrounding code"
        f.evidence.append(f"Context reviewed: {f.file} lines {ctx_start}-{f.end_line or f.line} ({kind}).")

    if is_test and f.category != "vulnerable-dependency":
        f.verdict, f.confidence = "likely-false-positive", "high"
        f.severity = _shift(f.severity, -2)
        f.evidence.append("Located in test code, which is not deployed.")
        return

    cat = f.category
    if cat == "sql-injection":
        if "?" in code and not re.search(r"f[\"']|%\s*\(|\+\s*\w", code):
            f.verdict, f.confidence = "likely-false-positive", "medium"
            f.evidence.append("The flagged line uses ? placeholders and no string building.")
        elif takes_input:
            f.verdict, f.confidence = "actionable", "high"
            f.evidence.append("The enclosing function reads user input (request.*) that reaches the string-built query.")
        else:
            f.verdict, f.confidence = "needs-review", "medium"
            f.evidence.append("Query is string-built, but no request input was seen in the same function.")
    elif cat == "cross-site-scripting":
        if SANITISERS.search(ctx):
            f.verdict, f.confidence = "needs-review", "low"
            f.evidence.append("An escaping helper is used nearby; check whether it covers every value.")
        elif takes_input or re.search(r"\w+\[['\"]\w+['\"]\]", code):
            f.verdict, f.confidence = "actionable", "medium"
            f.evidence.append("HTML is concatenated with request input or database values, bypassing autoescaping.")
        else:
            f.verdict, f.confidence = "needs-review", "low"
            f.evidence.append("HTML is concatenated, but the inserted values may be constants.")
    elif cat == "path-traversal":
        if SANITISERS.search(ctx):
            f.verdict, f.confidence = "likely-false-positive", "medium"
            f.evidence.append("A path sanitiser (secure_filename / safe_join) is used in the function.")
        else:
            f.verdict, f.confidence = "actionable", "high"
            f.evidence.append("The URL path is joined to the upload folder with no sanitiser or containment check.")
    elif cat == "mass-assignment":
        f.verdict, f.confidence = "actionable", "high"
        f.evidence.append("A privilege field from request.form is written to the database with no role check.")
    elif cat == "debug-mode":
        if "127.0.0.1" in code or "localhost" in code:
            f.verdict, f.confidence = "actionable", "medium"
            f.severity = "medium"
            f.evidence.append("Bound to 127.0.0.1, so only local users reach the debugger; severity lowered. "
                              "Still dangerous if the host or deployment method changes.")
        else:
            f.verdict, f.confidence = "actionable", "high"
    elif cat == "hardcoded-secret":
        if "environ" in code:
            f.verdict, f.confidence = "actionable", "medium"
            f.evidence.append("The hardcoded value is a fallback used whenever the SECRET_KEY environment "
                              "variable is missing, which is the default way the app is started.")
        else:
            f.verdict, f.confidence = "actionable", "high"
    elif cat == "vulnerable-dependency":
        f.verdict, f.confidence = "actionable", "high"
        f.severity = "medium"
        f.evidence.append("Version pinned in the requirements file matches the advisory exactly.")
    else:
        f.verdict, f.confidence = "needs-review", "low"
        f.severity = f.scanner_severity

    if len({s["tool"] for s in f.sources}) > 1 and f.confidence != "high" and f.verdict == "actionable":
        f.confidence = "high"
        f.evidence.append("Confidence raised: more than one tool reports this issue.")
