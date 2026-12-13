"""Run each scanner, convert its output to Finding objects, and never crash the agent.

Every runner returns (findings, status). status says whether the tool ran, so the
report can state clearly what was NOT scanned.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .models import Finding

RULES_DIR = Path(__file__).parent / "rules"
TIMEOUT = 300

BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def _status(tool, state, detail="", scanned=None):
    return {"tool": tool, "status": state, "detail": detail, "scanned": scanned or []}


def _run(cmd, cwd, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT, env=env)


def read_line(repo_root: str, rel_path: str, line: int) -> str:
    try:
        lines = (Path(repo_root) / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[line - 1].rstrip() if 0 < line <= len(lines) else ""
    except OSError:
        return ""


# ---------------------------------------------------------------- Bandit
def parse_bandit(data: dict, repo_root: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        path = os.path.relpath(r["filename"], repo_root) if os.path.isabs(r["filename"]) else r["filename"]
        path = path.replace("\\", "/").removeprefix("./")
        cwe = r.get("issue_cwe") or {}
        out.append(Finding(
            tool="bandit", rule_id=r["test_id"], title=r.get("test_name", r["test_id"]).replace("_", " "),
            file=path, line=int(r["line_number"]), end_line=int(max(r.get("line_range") or [r["line_number"]])),
            message=r["issue_text"], scanner_severity=BANDIT_SEVERITY.get(r.get("issue_severity", ""), "medium"),
            cwe=f"CWE-{cwe['id']}" if cwe.get("id") else "",
            code=read_line(repo_root, path, int(r["line_number"])),
            evidence=[f"bandit {r['test_id']} (severity {r.get('issue_severity')}, confidence {r.get('issue_confidence')})"],
        ))
    return out


def run_bandit(py_files: list[str], repo_root: str):
    if not py_files:
        return [], _status("bandit", "skipped", "no Python files changed")
    if not shutil.which("bandit"):
        return [], _status("bandit", "unavailable", "bandit is not installed")
    try:
        p = _run(["bandit", "-f", "json", "-q", *py_files], repo_root)
        data = json.loads(p.stdout or "{}")
        errors = data.get("errors", [])
        detail = "; ".join(f"{e.get('filename')}: {e.get('reason')}" for e in errors)
        return parse_bandit(data, repo_root), _status("bandit", "ok" if not errors else "partial", detail, py_files)
    except subprocess.TimeoutExpired:
        return [], _status("bandit", "error", f"timed out after {TIMEOUT}s")
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return [], _status("bandit", "error", f"could not parse output: {e}")


# ---------------------------------------------------------------- Semgrep
def parse_semgrep(data: dict, repo_root: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        cwe = str(cwe).split(":")[0].strip()
        path = r["path"].replace("\\", "/").removeprefix("./")
        line = int(r["start"]["line"])
        rule = r["check_id"].split(".")[-1]
        out.append(Finding(
            tool="semgrep", rule_id=rule, title=rule.replace("-", " "),
            file=path, line=line, end_line=int(r.get("end", {}).get("line", line)),
            message=extra.get("message", ""), scanner_severity=SEMGREP_SEVERITY.get(extra.get("severity", ""), "medium"),
            cwe=cwe, code=read_line(repo_root, path, line),
            evidence=[f"semgrep {rule} (severity {extra.get('severity')})"],
        ))
    return out


def run_semgrep(py_files: list[str], repo_root: str):
    if not py_files:
        return [], _status("semgrep", "skipped", "no Python files changed")
    if not shutil.which("semgrep"):
        return [], _status("semgrep", "unavailable", "semgrep is not installed")
    env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    try:
        p = _run(["semgrep", "scan", "--config", str(RULES_DIR), "--json", "--metrics=off",
                  "--disable-version-check", "--quiet", *py_files], repo_root, env)
        data = json.loads(p.stdout or "{}")
        errors = data.get("errors", [])
        detail = "; ".join(str(e.get("message", e))[:200] for e in errors)
        if p.returncode not in (0, 1) and not data.get("results"):
            return [], _status("semgrep", "error", detail or p.stderr[-300:])
        return parse_semgrep(data, repo_root), _status("semgrep", "ok" if not errors else "partial", detail, py_files)
    except subprocess.TimeoutExpired:
        return [], _status("semgrep", "error", f"timed out after {TIMEOUT}s")
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return [], _status("semgrep", "error", f"could not parse output: {e}")


# ---------------------------------------------------------------- pip-audit
def _requirement_line(repo_root: str, req_file: str, package: str) -> tuple[int, str]:
    for i, text in enumerate((Path(repo_root) / req_file).read_text().splitlines(), 1):
        if text.lower().replace("_", "-").startswith(package.lower().replace("_", "-")):
            return i, text.strip()
    return 0, ""


def parse_pip_audit(data: dict, repo_root: str, req_file: str) -> list[Finding]:
    out = []
    deps = data.get("dependencies", data if isinstance(data, list) else [])
    for dep in deps:
        for v in dep.get("vulns", []):
            line, code = _requirement_line(repo_root, req_file, dep["name"])
            fixes = ", ".join(v.get("fix_versions") or []) or "no fixed version published"
            out.append(Finding(
                tool="pip-audit", rule_id=v["id"], title=f"Vulnerable dependency {dep['name']} {dep.get('version', '')}",
                file=req_file, line=line, message=(v.get("description") or v["id"])[:400],
                scanner_severity="high", cwe="CWE-1395", code=code,
                evidence=[f"pip-audit {v['id']} affects {dep['name']}=={dep.get('version')}; fixed in: {fixes}"],
            ))
    return out


def run_pip_audit(req_files: list[str], repo_root: str):
    if not req_files:
        return [], _status("pip-audit", "skipped", "no requirements file changed")
    if not shutil.which("pip-audit"):
        return [], _status("pip-audit", "unavailable", "pip-audit is not installed")
    findings, problems = [], []
    for req in req_files:
        try:
            p = _run(["pip-audit", "-r", req, "-f", "json", "--progress-spinner", "off",
                      "--no-deps", "--disable-pip"], repo_root)
            if not p.stdout.strip():
                problems.append(f"{req}: {p.stderr.strip()[-300:] or 'no output'}")
                continue
            findings += parse_pip_audit(json.loads(p.stdout), repo_root, req)
        except subprocess.TimeoutExpired:
            problems.append(f"{req}: timed out after {TIMEOUT}s")
        except (json.JSONDecodeError, KeyError, ValueError, OSError) as e:
            problems.append(f"{req}: {e}")
    if problems and not findings and len(problems) == len(req_files):
        return [], _status("pip-audit", "error", "; ".join(problems))
    return findings, _status("pip-audit", "ok" if not problems else "partial", "; ".join(problems), req_files)
