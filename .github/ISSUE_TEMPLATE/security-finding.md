---
name: Security finding
about: One manually validated vulnerability in CyberRange
title: "[CR-XX] <short title>"
labels: security-finding
assignees: ''
---

<!-- One issue per finding. Do not paste scanner output: every finding must be validated by hand. -->

## ID
CR-XX

## Title
<!-- What is wrong, in one line. -->

## Affected route / function
<!-- Example: POST /route/<id> → function_name() in app.py, lines NN–NN -->

## Attacker role and preconditions
- **Attacker role:** <!-- anonymous / player / author / admin -->
- **Preconditions:** <!-- what the attacker needs before the attack works -->

## Reproduction steps
<!-- Numbered, from a fresh database. Include exact requests (curl or raw HTTP from Burp). -->
1.
2.
3.

## Expected behavior
<!-- What a secure application should do. -->

## Actual behavior
<!-- What CyberRange does instead. -->

## Root cause
<!-- Why the code behaves this way: the exact line(s) and the developer mistake. -->

## Impact
<!-- What an attacker gains, and which assets are affected. -->
- **Affected assets:**

## STRIDE mapping
<!-- One or more of: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege. Explain why. -->

## Severity and rationale
- **Severity:** <!-- Critical / High / Medium / Low -->
- **Rationale:** <!-- CVSS vector or likelihood × impact reasoning -->

## Remediation
<!-- The root-cause fix, not a workaround. -->

## Evidence
- **Before fix:** <!-- docs/evidence/CR-XX-before-*.png -->
- **After fix:** <!-- docs/evidence/CR-XX-after-*.png -->

## Regression test
<!-- tests/test_cr_XX_<name>.py::test_... : must FAIL on the vulnerable code and PASS after the fix. -->

## Owner
<!-- Team member responsible for this finding -->
