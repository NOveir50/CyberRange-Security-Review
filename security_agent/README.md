# Security review agent

Reviews the lines changed in a pull request with several security scanners, merges and checks their findings against the code, maps them to STRIDE, and writes a Markdown and a JSON report for a human reviewer.

**It assists reviewers. It never edits, commits, approves or merges code.** The workflow has read-only permissions and the agent always exits with code 0: people decide.

## How it works

```
git diff base...head ──► changed files + changed line numbers
        │
        ├─► Bandit    (Python security linter)           ─┐
        ├─► Semgrep   (rules in security_agent/rules/)   ─┼─► common Finding format
        └─► pip-audit (only if a requirements file changed)┘
                                   │
          keep findings on changed lines only
                                   │
          correlate: same file + same weakness + within 2 lines = one finding
                                   │
          validate with code context → actionable / needs-review / likely-false-positive
          classify → category, STRIDE + reasoning, severity, confidence, impact, remediation
                                   │
          apply human-approved false-positive records (false_positives.json)
                                   │
          optional AI second opinion (only with ANTHROPIC_API_KEY)
                                   │
          security_reports/security-review.md + security-review.json
```

| File | Role |
|---|---|
| `__main__.py` | Command line entry point; runs the pipeline |
| `diff.py` | Parses `git diff --unified=0` into changed line numbers per file |
| `scanners.py` | Runs each scanner, parses its JSON, reports `ok / partial / skipped / unavailable / error` |
| `rules/flask.yml` | Semgrep rules written for this Flask app (run offline, no registry needed) |
| `models.py` | The common `Finding` format and the fingerprint used for false-positive records |
| `correlate.py` | Merges duplicates across tools |
| `validate.py` | Reads the enclosing function and decides the verdict and confidence |
| `stride.py` | CWE → category, STRIDE with written reasoning, impact, remediation |
| `fp_store.py` | Loads and matches human-approved false-positive records |
| `llm.py` | Optional AI note per finding; never changes a verdict |
| `report.py` | Writes the Markdown and JSON reports |

## Setup and running locally

```bash
pip install -r requirements.txt
pip install bandit semgrep pip-audit      # any missing tool is reported, not fatal

# Review the current branch against main (what the PR changes)
python -m security_agent --base main --head HEAD

# Review every line of the project
python -m security_agent --all

# Options
--repo PATH     repository root (default .)
--out DIR       report folder (default security_reports)
--name NAME     report file name without extension (default security-review)
```

Optional AI second opinion: set `ANTHROPIC_API_KEY` (and optionally `ANTHROPIC_MODEL`). Without it the step is skipped and the report says so.

## In GitHub Actions

`.github/workflows/security-review.yml` runs on every pull request (`opened`, `synchronize`, `reopened`):

1. Checks out the PR with full history and diffs it against `origin/<base branch>`.
2. Installs the scanners (a failed install is reported as `unavailable`, not a crash).
3. Runs the agent, appends the Markdown report to the job summary, and uploads `security_reports/` as the artifact `security-review-pr-<number>`.

Security of the workflow itself: it uses `pull_request`, not `pull_request_target`, and `permissions: contents: read`, so code from a PR cannot write to the repository or read secrets from a fork.

## How reviewers use the results

1. Open the PR's **Checks → Security review agent → Summary**, or download the artifact.
2. **Actionable**: confirm by reading the code, then open a *Security finding* issue.
3. **Needs review**: the pattern matched but the context is unclear; decide by reading the code.
4. **Likely false positive**: the agent's opinion only. It is still listed so nothing is hidden.
5. To record a confirmed false positive, add an entry to `security_agent/false_positives.json` **in a pull request that another member approves**:

```json
{
  "fingerprint": "copy from the report",
  "rule_id": "B608",
  "file": "app.py",
  "reason": "query is built from constants only",
  "approved_by": "github-username",
  "approved_on": "2026-12-13",
  "expires": "2027-06-01"
}
```

An entry applies only to that rule, that file and that exact code line (the fingerprint is a hash of rule + file + code). If the line changes, the finding comes back for review. Entries missing `approved_by` or `reason`, or past `expires`, are ignored and reported.

## Example reports

- `security_reports/starter-full-review.md`: every line of the original starter app (`--all` on commit `da4600b`). 15 actionable findings, including SQL injection in `/login` and `/search`, the role mass assignment on `/profile`, path traversal in `/challenge-file`, the hardcoded `SECRET_KEY` fallback, debug mode, and vulnerable pinned dependencies.
- `security_reports/main-vs-starter.md`: the team's fixes compared with the starter. The issues above no longer appear on the changed lines; only `assert` / test-password patterns in test files remain, classified as likely false positives.

## Limitations

- **Pattern-based scanners do not understand business logic.** Missing authorization checks (e.g. the IDOR on the team activity API, CR-03), duplicate scoring (CR-02), the `is_published` flag never being enforced, and missing CSRF protection are not found by Bandit or Semgrep here. Manual review is still required.
- Only changed lines are reviewed. A vulnerability in untouched code that a change makes reachable is not reported.
- The custom Semgrep rules target patterns in this app; they are not a general Flask rule set.
- Validation is heuristic (e.g. "does the function read `request.*`"); it does not trace data flow across functions.
- Correlation uses file + weakness category + a 2-line window, so two distinct issues of the same type on adjacent lines would be merged.
- pip-audit runs only when a requirements file changes, uses `--no-deps` on the pinned versions, and needs network access to the vulnerability database.
- The AI note is an opinion from a language model and can be wrong; it is labelled and never changes a verdict.
