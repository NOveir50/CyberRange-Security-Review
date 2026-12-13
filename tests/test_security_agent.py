"""Unit tests for the security review agent. No scanner needs to be installed to run them."""
import datetime as dt
import json
import subprocess

import pytest

from security_agent import __main__ as agent
from security_agent import fp_store, llm, scanners
from security_agent.correlate import correlate
from security_agent.diff import parse_unified_diff
from security_agent.models import Finding
from security_agent.stride import classify
from security_agent.validate import validate

DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,0 +11,2 @@ def x():
+    a = 1
+    b = 2
@@ -40 +42 @@ def y():
-    old
+    new
diff --git a/gone.py b/gone.py
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-x
"""

APP = '''from flask import request
def search(db):
    q = request.args.get("q", "")
    sql = f"SELECT * FROM t WHERE x LIKE '%{q}%'"
    return db.execute(sql).fetchall()
'''


def test_diff_keeps_only_added_lines_and_skips_deleted_files():
    assert parse_unified_diff(DIFF) == {"app.py": {11, 12, 42}}


def test_bandit_and_semgrep_output_become_one_common_format(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    b = scanners.parse_bandit({"results": [{
        "filename": "app.py", "test_id": "B608", "test_name": "hardcoded_sql_expressions",
        "issue_text": "Possible SQL injection", "issue_severity": "MEDIUM", "issue_confidence": "LOW",
        "line_number": 4, "line_range": [4], "issue_cwe": {"id": 89}}]}, str(tmp_path))
    s = scanners.parse_semgrep({"results": [{
        "check_id": "rules.sql-built-with-string-formatting", "path": "app.py",
        "start": {"line": 4}, "end": {"line": 5},
        "extra": {"message": "SQL built with formatting", "severity": "ERROR", "metadata": {"cwe": "CWE-89"}}}]},
        str(tmp_path))
    for f in b + s:
        assert (f.file, f.line, f.cwe) == ("app.py", 4, "CWE-89")
        assert "SELECT" in f.code
    assert b[0].scanner_severity == "medium" and s[0].scanner_severity == "high"


def _f(tool, rule, line, cwe, file="app.py", code="x"):
    return Finding(tool=tool, rule_id=rule, title=rule, file=file, line=line, message="m", cwe=cwe, code=code)


def test_same_issue_from_two_tools_is_merged_and_different_issues_are_not():
    merged = correlate([_f("bandit", "B608", 4, "CWE-89"), _f("semgrep", "sql", 4, "CWE-89"),
                        _f("semgrep", "send-file", 4, "CWE-22"), _f("bandit", "B608", 40, "CWE-89")])
    assert len(merged) == 3
    sql = next(f for f in merged if f.line == 4 and f.cwe == "CWE-89")
    assert {s["tool"] for s in sql.sources} == {"bandit", "semgrep"}


def test_validation_uses_code_context(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(APP)
    real = _f("semgrep", "sql", 4, "CWE-89", code=APP.splitlines()[3])
    in_test = _f("semgrep", "sql", 4, "CWE-89", file="tests/test_x.py", code=APP.splitlines()[3])
    for f in (real, in_test):
        f.sources = [{"tool": "semgrep", "rule_id": "sql", "line": 4, "fingerprint": f.fingerprint()}]
        classify(f)
        validate(f, str(tmp_path))
    assert real.verdict == "actionable" and real.confidence == "high"
    assert "Tampering" in real.stride and real.stride_reasoning
    assert in_test.verdict == "likely-false-positive"


def test_false_positive_records_need_approval_scope_and_valid_date(tmp_path):
    f = _f("bandit", "B608", 4, "CWE-89", code="sql = 1")
    entry = {"fingerprint": f.fingerprint(), "rule_id": "B608", "file": "app.py",
             "reason": "constant query", "approved_by": "reviewer", "approved_on": "2026-12-13"}
    path = tmp_path / "fp.json"
    path.write_text(json.dumps({"entries": [entry,
                                            {**entry, "approved_by": ""},
                                            {**entry, "fingerprint": "old", "expires": "2020-01-01"}]}))
    entries, problems = fp_store.load(path, today=dt.date(2026, 12, 13))
    assert len(entries) == 1 and len(problems) == 2
    assert fp_store.match(f, entries)
    other_file = _f("bandit", "B608", 4, "CWE-89", file="other.py", code="sql = 1")
    assert fp_store.match(other_file, entries) is None


def test_missing_scanner_is_reported_not_crashed(monkeypatch):
    monkeypatch.setattr(scanners.shutil, "which", lambda _: None)
    for run in (scanners.run_bandit, scanners.run_semgrep):
        findings, status = run(["app.py"], ".")
        assert findings == [] and status["status"] == "unavailable"
    findings, status = scanners.run_pip_audit(["requirements.txt"], ".")
    assert status["status"] == "unavailable"


def test_ai_step_is_optional_and_never_changes_the_verdict(monkeypatch):
    f = _f("semgrep", "sql", 4, "CWE-89")
    f.verdict = "actionable"
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert llm.annotate([f], {})["status"] == "skipped"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    status = llm.annotate([f], {}, ask=lambda *a: "FALSE-POSITIVE because ...")
    assert status["status"] == "ok" and f.verdict == "actionable" and "FALSE-POSITIVE" in f.ai_note
    llm.annotate([f], {}, ask=lambda *a: (_ for _ in ()).throw(OSError("down")))
    assert "unavailable" in f.ai_note


def test_end_to_end_reviews_only_changed_lines(tmp_path, monkeypatch):
    git = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (tmp_path / "app.py").write_text("x = 1\n")
    git("add", "."); git("commit", "-q", "-m", "base")
    (tmp_path / "app.py").write_text("x = 1\n" + APP)
    git("commit", "-q", "-am", "pr")

    def fake_semgrep(files, repo):
        return [_f("semgrep", "sql", 1, "CWE-89", code="x = 1"),           # unchanged line: out of scope
                _f("semgrep", "sql", 5, "CWE-89", code=APP.splitlines()[3])], \
               {"tool": "semgrep", "status": "ok", "detail": "", "scanned": files}
    monkeypatch.setattr(agent.scanners, "run_bandit",
                        lambda f, r: ([], {"tool": "bandit", "status": "unavailable", "detail": "not installed", "scanned": []}))
    monkeypatch.setattr(agent.scanners, "run_semgrep", fake_semgrep)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    assert agent.main(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD"]) == 0
    data = json.loads((tmp_path / "security_reports" / "security-review.json").read_text())
    assert [f["line"] for f in data["findings"]] == [5]
    assert data["findings"][0]["human_review_status"] == "pending-human-review"
    assert any(s["tool"] == "bandit" for s in data["not_scanned"])
    md = (tmp_path / "security_reports" / "security-review.md").read_text()
    assert "Not fully scanned" in md and "SRA-001" in md
