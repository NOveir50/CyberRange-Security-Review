## Fixes
Closes #<!-- issue number -->

## Finding
CR-XX: <!-- title -->

## Root cause
<!-- Which code was wrong and why. -->

## What this PR changes
<!-- The fix, and why it fixes the root cause rather than the symptom. -->

## Regression test
- Test: `tests/test_cr_XX_<name>.py`
- [ ] The test **fails** on `main` before this fix (paste the failing output below)
- [ ] The test **passes** with this fix

<details><summary>Failing output before the fix</summary>

```
paste pytest output here
```
</details>

## Evidence
- Before: <!-- docs/evidence/CR-XX-before-*.png -->
- After: <!-- docs/evidence/CR-XX-after-*.png -->

## Checklist
- [ ] One finding per PR
- [ ] Branch name follows `fix/CR-XX-short-name`
- [ ] Commits are small and their messages explain what and why
- [ ] All tests pass locally (`pytest -v`)
- [ ] Reviewed by at least one other team member
