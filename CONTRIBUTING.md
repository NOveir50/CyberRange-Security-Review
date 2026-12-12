# Team workflow

Every finding follows the same path, so the Git history shows who did what:

```
Issue  →  branch  →  commits  →  Pull Request  →  review by another member  →  merge
```

## 1. Open an issue
- Use the **Security finding** issue template (New issue → Security finding).
- Finding IDs: `CR-01`, `CR-02`, … Reserve the next free ID in `docs/findings/README.md` first.
- Assign yourself and add the `security-finding` label.

## 2. Create a branch from `main`
One branch per finding:

```bash
git checkout main
git pull
git checkout -b fix/CR-03-short-name
```

## 3. Commit
- Write the **regression test first** and commit it on its own. It must fail on the vulnerable code.
- Then commit the fix. The test must now pass.
- Small commits. Message format: `CR-03: what changed and why`

## 4. Open a Pull Request
- Base: `main`. The PR template asks for root cause, test output before/after, and evidence.
- Put `Closes #<issue number>` in the description so the issue closes on merge.
- GitHub Actions runs `pytest` automatically on every push and PR.

## 5. Review
- Another member reviews: comments on specific lines, asks why, checks the test really fails without the fix.
- Merge only after approval and green checks.

## Where things go
| What | Where |
|---|---|
| Regression tests | `tests/test_cr_XX_<name>.py` |
| Screenshots / request logs | `docs/evidence/CR-XX-before-*.png`, `CR-XX-after-*.png` |
| Findings index | `docs/findings/README.md` |
| Threat model (Microsoft TMT) | `docs/threat-model/` |

## Running locally
```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py                    # http://127.0.0.1:5000
pytest -v
```
