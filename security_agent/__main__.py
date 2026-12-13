"""CyberRange security review agent.

Usage:
  python -m security_agent --base origin/main --head HEAD
  python -m security_agent --all            # review every line (diff against an empty tree)
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from . import fp_store, llm, report, scanners
from .correlate import correlate
from .diff import EMPTY_TREE, changed_lines
from .models import REVIEW_KNOWN_FP
from .stride import classify
from .validate import function_context, validate


def in_scope(f, changed: dict) -> bool:
    lines = changed.get(f.file)
    if lines is None:
        return False
    if f.category == "vulnerable-dependency" or f.line == 0:
        return True                      # the requirements file itself changed
    return any(n in lines for n in range(f.line, (f.end_line or f.line) + 1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Security review of the lines changed in a pull request")
    ap.add_argument("--base", default="origin/main", help="base commit or branch of the PR")
    ap.add_argument("--head", default="HEAD", help="head commit of the PR")
    ap.add_argument("--repo", default=".", help="repository root")
    ap.add_argument("--out", default="security_reports", help="output folder for the reports")
    ap.add_argument("--all", action="store_true", help="review every line, not only the changes")
    ap.add_argument("--name", default="security-review", help="base file name of the reports")
    args = ap.parse_args(argv)

    repo = str(Path(args.repo).resolve())
    base = EMPTY_TREE if args.all else args.base
    try:
        changed = changed_lines(base, args.head, repo)
    except Exception as e:
        print(f"[agent] could not compute the PR diff ({e}); nothing reviewed", file=sys.stderr)
        changed = {}
    changed = {p: l for p, l in changed.items() if (Path(repo) / p).is_file()}
    py_files = sorted(p for p in changed if p.endswith(".py") and not p.startswith("security_agent/"))
    req_files = sorted(p for p in changed if Path(p).name.startswith("requirements") and p.endswith(".txt"))

    raw, statuses = [], []
    for runner, files in ((scanners.run_bandit, py_files), (scanners.run_semgrep, py_files),
                          (scanners.run_pip_audit, req_files)):
        found, status = runner(files, repo)
        raw += found
        statuses.append(status)

    for f in raw:
        classify(f)                     # category is needed to correlate
    findings = [f for f in correlate(raw)]
    for f in findings:
        classify(f)
    findings = [f for f in findings if in_scope(f, changed)]

    for i, f in enumerate(sorted(findings, key=lambda x: (x.file, x.line)), 1):
        f.id = f"SRA-{i:03d}"
        validate(f, repo)

    entries, fp_problems = fp_store.load()
    kept, suppressed = [], []
    for f in findings:
        e = fp_store.match(f, entries)
        if e:
            f.human_review_status = REVIEW_KNOWN_FP
            f.evidence.append(f"Recorded as false positive by {e['approved_by']} on {e['approved_on']}: {e['reason']}")
            suppressed.append(f)
        else:
            kept.append(f)

    contexts = {id(f): function_context(repo, f.file, f.line)[0] for f in kept if f.line}
    ai = llm.annotate([f for f in kept if f.verdict != "likely-false-positive"], contexts)

    meta = {
        "base": "empty tree (full review)" if args.all else args.base,
        "head": args.head,
        "changed_files": sorted(changed),
        "changed_lines": sum(len(v) for v in changed.values()),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    out = Path(repo) / args.out
    out.mkdir(parents=True, exist_ok=True)
    report.write_json(out / f"{args.name}.json", meta, statuses, kept, suppressed, fp_problems, ai)
    report.write_markdown(out / f"{args.name}.md", meta, statuses, kept, suppressed, fp_problems, ai)
    s = report.summary(kept, suppressed)
    print(f"[agent] {s.get('actionable', 0)} actionable, {s.get('needs-review', 0)} need review, "
          f"{s.get('likely-false-positive', 0)} likely false positive, {len(suppressed)} known false positive. "
          f"Reports in {out}")
    return 0   # the agent informs; humans decide. It never fails the build on its own.


if __name__ == "__main__":
    sys.exit(main())
