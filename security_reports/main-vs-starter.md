# Security review report

> **This report assists a human reviewer. It does not approve, block, modify or merge anything.** Every finding stays `pending-human-review` until a team member confirms it or records it as a false positive.

- **Compared:** `da4600b` → `HEAD`
- **Changed files reviewed:** `.github/ISSUE_TEMPLATE/security-finding.md`, `.github/pull_request_template.md`, `.github/workflows/tests.yml`, `CONTRIBUTING.md`, `app.py`, `docs/evidence/README.md`, `docs/findings/README.md`, `docs/threat-model/CyberRange_Threat_Model_v3.tm7`, `docs/threat-model/README.md`, `tests/conftest.py`, `tests/test_cr_01_profile_role_escalation.py`, `tests/test_cr_03_activity_idor.py`, `tests/tests/test_cr_04_stored_xss.py`
- **Changed lines in scope:** 402
- **Generated:** 2026-12-13 18:58 UTC

## Scanner coverage

| Tool | Status | Details |
|---|---|---|
| bandit | ✅ ok | - |
| semgrep | ✅ ok | - |
| pip-audit | ➖ skipped | no requirements file changed |
| AI second opinion | ➖ skipped | ANTHROPIC_API_KEY not set; AI second opinion not produced |

## Summary

| Actionable | Needs review | Likely false positive | Known false positive (suppressed) |
|---|---|---|---|
| 0 | 0 | 9 | 0 |

## Findings

### SRA-001: hardcoded password funcarg

- **Location:** `tests/conftest.py:7-8`
- **Verdict:** likely-false-positive
- **Severity / confidence:** low / high
- **Category / STRIDE:** hardcoded-secret / Spoofing, Tampering
- **STRIDE reasoning:** Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any user_id (Spoofing) and alters its contents (Tampering).
- **Reported by:** bandit B106 (CWE-259)
- **Explanation:** Possible hardcoded password: 'test-only-secret'
- **Code:** `app.config.update(TESTING=True, SECRET_KEY="test-only-secret",`
- **Evidence:**
  - bandit B106 (severity LOW, confidence MEDIUM)
  - Context reviewed: tests/conftest.py lines 6-8 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** Log in as any user, including admin, without a password.
- **Recommended remediation:** Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32).
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `9fff829ff84650bf`

### SRA-002: hardcoded password string

- **Location:** `tests/test_cr_01_profile_role_escalation.py:24`
- **Verdict:** likely-false-positive
- **Severity / confidence:** low / high
- **Category / STRIDE:** hardcoded-secret / Spoofing, Tampering
- **STRIDE reasoning:** Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any user_id (Spoofing) and alters its contents (Tampering).
- **Reported by:** bandit B105 (CWE-259)
- **Explanation:** Possible hardcoded password: 'MayaPass!2026'
- **Code:** `client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})`
- **Evidence:**
  - bandit B105 (severity LOW, confidence MEDIUM)
  - Context reviewed: tests/test_cr_01_profile_role_escalation.py lines 23-24 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** Log in as any user, including admin, without a password.
- **Recommended remediation:** Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32).
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `b307eb20964ab967`

### SRA-005: hardcoded password string

- **Location:** `tests/test_cr_01_profile_role_escalation.py:36`
- **Verdict:** likely-false-positive
- **Severity / confidence:** low / high
- **Category / STRIDE:** hardcoded-secret / Spoofing, Tampering
- **STRIDE reasoning:** Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any user_id (Spoofing) and alters its contents (Tampering).
- **Reported by:** bandit B105 (CWE-259)
- **Explanation:** Possible hardcoded password: 'MayaPass!2026'
- **Code:** `client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})`
- **Evidence:**
  - bandit B105 (severity LOW, confidence MEDIUM)
  - Context reviewed: tests/test_cr_01_profile_role_escalation.py lines 35-36 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** Log in as any user, including admin, without a password.
- **Recommended remediation:** Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32).
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `b307eb20964ab967`

### SRA-003: assert used

- **Location:** `tests/test_cr_01_profile_role_escalation.py:25`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert role_of("maya") == "player"`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_cr_01_profile_role_escalation.py lines 23-25 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `e2933f4ef42c0805`

### SRA-004: assert used

- **Location:** `tests/test_cr_01_profile_role_escalation.py:30-32`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101, bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert role_of("maya") == "player"`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_cr_01_profile_role_escalation.py lines 23-32 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `e2933f4ef42c0805`

### SRA-006: assert used

- **Location:** `tests/test_cr_01_profile_role_escalation.py:43`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert email == "maya.new@cyberrange.local"`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_cr_01_profile_role_escalation.py lines 35-43 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `dc063e49a4d9a848`

### SRA-007: assert used

- **Location:** `tests/test_cr_03_activity_idor.py:3`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert client.get("/api/team/2/activity").status_code == 403`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_cr_03_activity_idor.py lines 1-3 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `9d5437e6e736c88b`

### SRA-008: assert used

- **Location:** `tests/test_cr_03_activity_idor.py:10-11`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101, bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert response.status_code == 200`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_cr_03_activity_idor.py lines 6-11 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `67eefed9e9610d48`

### SRA-009: assert used

- **Location:** `tests/tests/test_cr_04_stored_xss.py:8-9`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101, bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert payload not in html`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/tests/test_cr_04_stored_xss.py lines 1-9 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `946f8d2e01678bf1`

## How to act on this report

1. Confirm each **actionable** finding and open a Security finding issue for it.
2. Check **needs-review** findings by reading the code; promote or dismiss them.
3. To record a false positive, add its fingerprint, rule_id and file to `security_agent/false_positives.json` with your reason and name, in a pull request that another member approves.
