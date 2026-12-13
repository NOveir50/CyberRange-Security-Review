# CyberRange — Security Review Agent&nbsp;

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.
---

## Our solution

Implementation: [`security_agent/`](security_agent/) · Workflow: [`.github/workflows/security-review.yml`](.github/workflows/security-review.yml) · Reports: [`security_reports/`](security_reports/) · Documentation: [`security_agent/README.md`](security_agent/README.md)

### How each requirement is met

| Requirement | How | Where |
|---|---|---|
| Review only changed files and lines | `git diff --unified=0 base...head` is parsed into line numbers per file; only changed Python / requirements files are scanned and only findings whose line range touches a changed line are kept | `diff.py`, `__main__.in_scope` |
| At least two scanners | Bandit, Semgrep (custom offline rules for this app) and pip-audit (when a requirements file changes) | `scanners.py`, `rules/flask.yml` |
| Common format + correlation | Every tool's JSON is converted to one `Finding` dataclass; findings in the same file, same weakness category and within 2 lines are merged, keeping every source as evidence | `models.py`, `correlate.py` |
| Contextual validation | The enclosing function is read: e.g. SQL built from strings in a function that reads `request.*` → actionable; `?` placeholders → likely false positive; test files → likely false positive; debug bound to 127.0.0.1 → severity lowered | `validate.py` |
| STRIDE with reasoning | CWE → category and STRIDE, each with a written explanation; dependency advisories are mapped from their text | `stride.py` |
| Severity + confidence + evidence | Base severity per weakness, adjusted by context; confidence from context and from agreement between tools; evidence lists scanner rules and the context checks made | `stride.py`, `validate.py` |
| False-positive memory, human-approved and scoped | `false_positives.json` is only read by the agent. Entries need `approved_by`, `reason`, `rule_id`, `file` and a fingerprint of the exact code line, and are added through a reviewed PR. Entries can expire. Suppressed findings are still listed in the report | `fp_store.py`, `false_positives.json` |
| Graceful failure | Each scanner returns a status (`ok / partial / skipped / unavailable / error`) instead of raising; the report lists what was not scanned; the AI step and the diff step degrade the same way | `scanners.py`, `report.py` |
| Markdown + JSON reports | `security-review.md` for people, `security-review.json` for tools | `report.py` |
| GitHub Actions on PR events + artifact | Runs on `pull_request`; uploads `security_reports/` as an artifact and adds the Markdown to the job summary | `.github/workflows/security-review.yml` |
| Human review, no automatic changes | Read-only workflow permissions; the agent writes only report files and always exits 0; every finding starts as `pending-human-review` | workflow, `__main__.py` |

### Where AI is used

The agent's verdicts are rule-based and reproducible. When `ANTHROPIC_API_KEY` is available (repository secret), each finding also gets a short AI second opinion (REAL / FALSE-POSITIVE / UNSURE with a reason) shown to the reviewer as a labelled note. It never changes the verdict, severity or review status, and any API error is recorded and skipped.

### Results on this project

- Full review of the original starter app: 19 findings, 15 actionable (SQL injection in `/login` and `/search`, role mass assignment on `/profile`, path traversal in `/challenge-file`, XSS via string-built HTML, hardcoded `SECRET_KEY` fallback, debug mode, vulnerable dependencies), 2 needing review, 2 likely false positives in tests. See `security_reports/starter-full-review.md`.
- The team's fixes compared with the starter: none of those issues remain on the changed lines; 9 test-code patterns are classified as likely false positives. See `security_reports/main-vs-starter.md`.

### Tests

`tests/test_security_agent.py` covers diff parsing, normalisation of Bandit and Semgrep output, correlation, contextual validation, false-positive approval/scope/expiry rules, missing scanners, the optional AI step, and an end-to-end run that proves unchanged lines are not reported. They need no scanner installed, so they run in the existing test workflow.

### Limitations

See [`security_agent/README.md`](security_agent/README.md#limitations). The main one: pattern-based scanners do not find business-logic flaws such as missing authorization checks or duplicate scoring, which the team found by manual review.
