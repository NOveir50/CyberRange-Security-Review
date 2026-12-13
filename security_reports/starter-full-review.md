# Security review report

> **This report assists a human reviewer. It does not approve, block, modify or merge anything.** Every finding stays `pending-human-review` until a team member confirms it or records it as a false positive.

- **Compared:** `empty tree (full review)` → `HEAD`
- **Changed files reviewed:** `.github/workflows/tests.yml`, `.gitignore`, `README.md`, `app.py`, `instance/uploads/evidence_readme.txt`, `requirements.txt`, `tests/README.md`, `tests/test_smoke.py`
- **Changed lines in scope:** 408
- **Generated:** 2026-12-13 18:58 UTC

## Scanner coverage

| Tool | Status | Details |
|---|---|---|
| bandit | ✅ ok | - |
| semgrep | ✅ ok | - |
| pip-audit | ✅ ok | - |
| AI second opinion | ➖ skipped | ANTHROPIC_API_KEY not set; AI second opinion not produced |

## Summary

| Actionable | Needs review | Likely false positive | Known false positive (suppressed) |
|---|---|---|---|
| 15 | 2 | 2 | 0 |

## Findings

### SRA-001: hardcoded secret key default

- **Location:** `app.py:7`
- **Verdict:** actionable
- **Severity / confidence:** high / medium
- **Category / STRIDE:** hardcoded-secret / Spoofing, Tampering
- **STRIDE reasoning:** Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any user_id (Spoofing) and alters its contents (Tampering).
- **Reported by:** semgrep hardcoded-secret-key-default (CWE-798)
- **Explanation:** SECRET_KEY falls back to a hardcoded value. Anyone who knows it can forge signed session cookies.
- **Code:** `app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`
- **Evidence:**
  - semgrep hardcoded-secret-key-default (severity WARNING)
  - Context reviewed: app.py lines 1-7 (surrounding code).
  - The hardcoded value is a fallback used whenever the SECRET_KEY environment variable is missing, which is the default way the app is started.
- **Potential impact:** Log in as any user, including admin, without a password.
- **Recommended remediation:** Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32).
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `72e2272d1cdff8b9`

### SRA-002: sql built with string formatting

- **Location:** `app.py:142-143`
- **Verdict:** actionable
- **Severity / confidence:** high / high
- **Category / STRIDE:** sql-injection / Tampering, Information Disclosure, Elevation of Privilege
- **STRIDE reasoning:** User input changes the structure of the SQL query: the attacker can read rows they should not see (Information Disclosure), modify data (Tampering) and bypass login or role checks that rely on the query (Elevation of Privilege).
- **Reported by:** semgrep sql-built-with-string-formatting, bandit B608 (CWE-89)
- **Explanation:** SQL query built with string formatting or concatenation. User input in the string can change the query (SQL injection). Use ? placeholders.
- **Code:** `sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`
- **Evidence:**
  - semgrep sql-built-with-string-formatting (severity ERROR)
  - bandit B608 (severity MEDIUM, confidence LOW)
  - Reported independently by 2 tools (bandit, semgrep).
  - Context reviewed: app.py lines 137-143 (enclosing function).
  - The enclosing function reads user input (request.*) that reaches the string-built query.
- **Potential impact:** Read or modify any table, including users and flag hashes; log in without a password.
- **Recommended remediation:** Use parameterised queries with ? placeholders and pass values separately; never build SQL with f-strings, % or +.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `90d8b1a7c3654ebb`

### SRA-005: privileged field from request

- **Location:** `app.py:239-240`
- **Verdict:** actionable
- **Severity / confidence:** high / high
- **Category / STRIDE:** mass-assignment / Elevation of Privilege, Tampering
- **STRIDE reasoning:** A privilege field is taken from the request: a normal user grants themselves a higher role (Elevation of Privilege) by modifying their own user record (Tampering).
- **Reported by:** semgrep privileged-field-from-request (CWE-915)
- **Explanation:** A privilege field (role / is_admin) is read from the request and written to the database. Users can grant themselves privileges (mass assignment).
- **Code:** `role=request.form.get("role"); email=request.form.get("email","")`
- **Evidence:**
  - semgrep privileged-field-from-request (severity ERROR)
  - Context reviewed: app.py lines 237-240 (enclosing function).
  - A privilege field from request.form is written to the database with no role check.
- **Potential impact:** Any registered user becomes admin or author.
- **Recommended remediation:** Never accept privilege fields from user input; allow-list the editable fields and change roles only through an admin-only route.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `5f2cf45ce80dfed7`

### SRA-006: send file with user path

- **Location:** `app.py:250-252`
- **Verdict:** actionable
- **Severity / confidence:** high / high
- **Category / STRIDE:** path-traversal / Information Disclosure
- **STRIDE reasoning:** A ../ path makes the server read files outside the upload folder, disclosing source code, the database or secrets (Information Disclosure).
- **Reported by:** semgrep send-file-with-user-path (CWE-22)
- **Explanation:** send_file() is given a path joined from user input. ../ sequences can read files outside the upload folder (path traversal). Use safe_join / secure_filename and check the resolved path.
- **Code:** `path=os.path.join(app.config["UPLOAD_FOLDER"],filename)`
- **Evidence:**
  - semgrep send-file-with-user-path (severity ERROR)
  - Context reviewed: app.py lines 249-252 (enclosing function).
  - The URL path is joined to the upload folder with no sanitiser or containment check.
- **Potential impact:** Download of arbitrary files readable by the app, e.g. app.py or instance/cyberrange.sqlite.
- **Recommended remediation:** Use werkzeug.utils.safe_join (or send_from_directory) and reject paths that resolve outside the upload folder.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `bfc84d25dc46b98c`

### SRA-007: sql built with string formatting

- **Location:** `app.py:258-259`
- **Verdict:** actionable
- **Severity / confidence:** high / high
- **Category / STRIDE:** sql-injection / Tampering, Information Disclosure, Elevation of Privilege
- **STRIDE reasoning:** User input changes the structure of the SQL query: the attacker can read rows they should not see (Information Disclosure), modify data (Tampering) and bypass login or role checks that rely on the query (Elevation of Privilege).
- **Reported by:** semgrep sql-built-with-string-formatting, bandit B608 (CWE-89)
- **Explanation:** SQL query built with string formatting or concatenation. User input in the string can change the query (SQL injection). Use ? placeholders.
- **Code:** `sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"`
- **Evidence:**
  - semgrep sql-built-with-string-formatting (severity ERROR)
  - bandit B608 (severity MEDIUM, confidence LOW)
  - Reported independently by 2 tools (bandit, semgrep).
  - Context reviewed: app.py lines 256-259 (enclosing function).
  - The enclosing function reads user input (request.*) that reaches the string-built query.
- **Potential impact:** Read or modify any table, including users and flag hashes; log in without a password.
- **Recommended remediation:** Use parameterised queries with ? placeholders and pass values separately; never build SQL with f-strings, % or +.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `008040cee47faf7d`

### SRA-004: html built by string concatenation

- **Location:** `app.py:224`
- **Verdict:** actionable
- **Severity / confidence:** medium / medium
- **Category / STRIDE:** cross-site-scripting / Tampering, Spoofing, Information Disclosure
- **STRIDE reasoning:** Injected script runs in other users' browsers: it alters the page they see (Tampering), performs actions as them (Spoofing) and can read data shown to them (Information Disclosure).
- **Reported by:** semgrep html-built-by-string-concatenation (CWE-79)
- **Explanation:** HTML is built by concatenating or formatting strings in Python, which bypasses Jinja2 autoescaping. Values from users can inject script (XSS).
- **Code:** `return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")`
- **Evidence:**
  - semgrep html-built-by-string-concatenation (severity WARNING)
  - Context reviewed: app.py lines 220-224 (enclosing function).
  - HTML is concatenated with request input or database values, bypassing autoescaping.
- **Potential impact:** Script execution in other players' or admins' sessions.
- **Recommended remediation:** Render values through Jinja2 templates with autoescaping ({{ value }}) instead of building HTML with string concatenation or f-strings; never mark user data |safe.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `952fff8669d090d2`

### SRA-008: html built by string concatenation

- **Location:** `app.py:260-261`
- **Verdict:** actionable
- **Severity / confidence:** medium / medium
- **Category / STRIDE:** cross-site-scripting / Tampering, Spoofing, Information Disclosure
- **STRIDE reasoning:** Injected script runs in other users' browsers: it alters the page they see (Tampering), performs actions as them (Spoofing) and can read data shown to them (Information Disclosure).
- **Reported by:** semgrep html-built-by-string-concatenation (CWE-79)
- **Explanation:** HTML is built by concatenating or formatting strings in Python, which bypasses Jinja2 autoescaping. Values from users can inject script (XSS).
- **Code:** `return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+`
- **Evidence:**
  - semgrep html-built-by-string-concatenation (severity WARNING)
  - Context reviewed: app.py lines 256-261 (enclosing function).
  - HTML is concatenated with request input or database values, bypassing autoescaping.
- **Potential impact:** Script execution in other players' or admins' sessions.
- **Recommended remediation:** Render values through Jinja2 templates with autoescaping ({{ value }}) instead of building HTML with string concatenation or f-strings; never mark user data |safe.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `3ca1565811ece187`

### SRA-010: flask debug enabled

- **Location:** `app.py:320`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** debug-mode / Elevation of Privilege
- **STRIDE reasoning:** The Werkzeug debugger executes Python sent from the browser; anyone who reaches it runs code as the server (Elevation of Privilege).
- **Reported by:** semgrep flask-debug-enabled, bandit B201 (CWE-489)
- **Explanation:** Flask debug mode enables the Werkzeug debugger, which allows code execution if reachable.
- **Code:** `app.run(host="127.0.0.1",port=5000,debug=True)`
- **Evidence:**
  - semgrep flask-debug-enabled (severity WARNING)
  - bandit B201 (severity HIGH, confidence MEDIUM)
  - Reported independently by 2 tools (bandit, semgrep).
  - Context reviewed: app.py lines 312-320 (enclosing function).
  - Bound to 127.0.0.1, so only local users reach the debugger; severity lowered. Still dangerous if the host or deployment method changes.
  - Confidence raised: more than one tool reports this issue.
- **Potential impact:** Remote code execution on the host if the debugger is reachable.
- **Recommended remediation:** Never run with debug=True outside local development; control it with an environment variable that defaults to off.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `4e4be09413292ff3`

### SRA-011: Vulnerable dependency flask 3.1.0

- **Location:** `requirements.txt:1`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Spoofing
- **STRIDE reasoning:** Derived from the advisory text: the advisory concerns signing keys / authentication.
- **Reported by:** pip-audit PYSEC-2026-1377 (CWE-1395)
- **Explanation:** In Flask 3.1.0, the way fallback key configuration was handled resulted in the last fallback key being used for signing, rather than the current signing key.  Signing is provided by the `itsdangerous` library. A list of keys can be passed, and it expects the last (top) key in the list to be the most recent key, and uses that for signing. Flask was incorrectly constructing that list in reverse, pas
- **Code:** `Flask==3.1.0`
- **Evidence:**
  - pip-audit PYSEC-2026-1377 affects flask==3.1.0; fixed in: 3.1.1
  - Context reviewed: requirements.txt lines 1-1 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `3fd44b990a1bdf7a`

### SRA-012: Vulnerable dependency flask 3.1.0

- **Location:** `requirements.txt:1`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Spoofing
- **STRIDE reasoning:** Derived from the advisory text: the advisory concerns signing keys / authentication.
- **Reported by:** pip-audit PYSEC-2026-2151 (CWE-1395)
- **Explanation:** When the `session` object is accessed, Flask should set the `Vary: Cookie` header. This instructs caches not to cache the response, as it may contain information specific to a logged in user. This is handled in most cases, but some forms of access such as the Python `in` operator were overlooked.  The severity depends on the application's use of the session, and the cache's behavior regarding cook
- **Code:** `Flask==3.1.0`
- **Evidence:**
  - pip-audit PYSEC-2026-2151 affects flask==3.1.0; fixed in: 3.1.3
  - Context reviewed: requirements.txt lines 1-1 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `2bb03bfd339b5f78`

### SRA-013: Vulnerable dependency werkzeug 3.1.3

- **Location:** `requirements.txt:2`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Information Disclosure
- **STRIDE reasoning:** Derived from the advisory text: the advisory mentions data exposure.
- **Reported by:** pip-audit PYSEC-2026-2046 (CWE-1395)
- **Explanation:** Werkzeug's `safe_join` function allows path segments with Windows device names. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under a directory. If the application is running on Windows, and the requested path ends with a special d
- **Code:** `Werkzeug==3.1.3`
- **Evidence:**
  - pip-audit PYSEC-2026-2046 affects werkzeug==3.1.3; fixed in: 3.1.4
  - Context reviewed: requirements.txt lines 1-2 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `aeba008120761ade`

### SRA-014: Vulnerable dependency werkzeug 3.1.3

- **Location:** `requirements.txt:2`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Information Disclosure
- **STRIDE reasoning:** Derived from the advisory text: the advisory mentions data exposure.
- **Reported by:** pip-audit PYSEC-2026-2044 (CWE-1395)
- **Explanation:** Werkzeug's `safe_join` function allows path segments with Windows device names that have file extensions or trailing spaces. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. Windows still accepts them with any file extension, such as `CON.txt`, or trailing spaces such as `CON `.  This was previously reported as https:
- **Code:** `Werkzeug==3.1.3`
- **Evidence:**
  - pip-audit PYSEC-2026-2044 affects werkzeug==3.1.3; fixed in: 3.1.5
  - Context reviewed: requirements.txt lines 1-2 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `61178ae433d63c93`

### SRA-015: Vulnerable dependency werkzeug 3.1.3

- **Location:** `requirements.txt:2`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Tampering
- **STRIDE reasoning:** Derived from the advisory text: no keyword matched; reviewer must confirm from the advisory.
- **Reported by:** pip-audit PYSEC-2026-2320 (CWE-1395)
- **Explanation:** Werkzeug's `safe_join` function allows Windows device names as filenames if when preceded by other path segments.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the added filtering failed to account for the fact that `safe_join` accepts paths with multiple segments, such as `example/NUL`.  `send_from_directory` uses `safe_join` to 
- **Code:** `Werkzeug==3.1.3`
- **Evidence:**
  - pip-audit PYSEC-2026-2320 affects werkzeug==3.1.3; fixed in: 3.1.6
  - Context reviewed: requirements.txt lines 1-2 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `4ae647ea46266f8f`

### SRA-016: Vulnerable dependency werkzeug 3.1.3

- **Location:** `requirements.txt:2`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Tampering
- **STRIDE reasoning:** Derived from the advisory text: no keyword matched; reviewer must confirm from the advisory.
- **Reported by:** pip-audit PYSEC-2026-4312 (CWE-1395)
- **Explanation:** Werkzeug's `safe_join` function allows Windows device names as filenames when they have an empty ADS marker on NTFS.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the added filtering failed to account for the fact Windows allows special device names with an empty ADS marker, such as `NUL:`.  `send_from_directory` uses `safe_join` 
- **Code:** `Werkzeug==3.1.3`
- **Evidence:**
  - pip-audit PYSEC-2026-4312 affects werkzeug==3.1.3; fixed in: 3.1.9
  - Context reviewed: requirements.txt lines 1-2 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `b22ca2fa12979251`

### SRA-017: Vulnerable dependency pytest 8.3.4

- **Location:** `requirements.txt:3`
- **Verdict:** actionable
- **Severity / confidence:** medium / high
- **Category / STRIDE:** vulnerable-dependency / Denial of Service
- **STRIDE reasoning:** Derived from the advisory text: the advisory mentions resource exhaustion or crashes.
- **Reported by:** pip-audit PYSEC-2026-1845 (CWE-1395)
- **Explanation:** pytest through 9.0.2 on UNIX relies on directories with the `/tmp/pytest-of-{user}` name pattern, which allows local users to cause a denial of service or possibly gain privileges.
- **Code:** `pytest==8.3.4`
- **Evidence:**
  - pip-audit PYSEC-2026-1845 affects pytest==8.3.4; fixed in: 9.0.3
  - Context reviewed: requirements.txt lines 1-3 (surrounding code).
  - Version pinned in the requirements file matches the advisory exactly.
- **Potential impact:** Depends on the advisory; see the evidence.
- **Recommended remediation:** Upgrade the package to a fixed version listed in the evidence and re-run the tests.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `a6b4229ab575c7f8`

### SRA-003: html built by string concatenation

- **Location:** `app.py:215-216`
- **Verdict:** needs-review
- **Severity / confidence:** medium / low
- **Category / STRIDE:** cross-site-scripting / Tampering, Spoofing, Information Disclosure
- **STRIDE reasoning:** Injected script runs in other users' browsers: it alters the page they see (Tampering), performs actions as them (Spoofing) and can read data shown to them (Information Disclosure).
- **Reported by:** semgrep html-built-by-string-concatenation (CWE-79)
- **Explanation:** HTML is built by concatenating or formatting strings in Python, which bypasses Jinja2 autoescaping. Values from users can inject script (XSS).
- **Code:** `return page("<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>"+`
- **Evidence:**
  - semgrep html-built-by-string-concatenation (severity WARNING)
  - Context reviewed: app.py lines 212-216 (enclosing function).
  - HTML is concatenated, but the inserted values may be constants.
- **Potential impact:** Script execution in other players' or admins' sessions.
- **Recommended remediation:** Render values through Jinja2 templates with autoescaping ({{ value }}) instead of building HTML with string concatenation or f-strings; never mark user data |safe.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `5cfea7d3398714ef`

### SRA-009: html built by string concatenation

- **Location:** `app.py:267-268`
- **Verdict:** needs-review
- **Severity / confidence:** medium / low
- **Category / STRIDE:** cross-site-scripting / Tampering, Spoofing, Information Disclosure
- **STRIDE reasoning:** Injected script runs in other users' browsers: it alters the page they see (Tampering), performs actions as them (Spoofing) and can read data shown to them (Information Disclosure).
- **Reported by:** semgrep html-built-by-string-concatenation (CWE-79)
- **Explanation:** HTML is built by concatenating or formatting strings in Python, which bypasses Jinja2 autoescaping. Values from users can inject script (XSS).
- **Code:** `return page("<h1>Challenge Management</h1><a href=/manage/new>New challenge</a><ul>"+`
- **Evidence:**
  - semgrep html-built-by-string-concatenation (severity WARNING)
  - Context reviewed: app.py lines 265-268 (enclosing function).
  - HTML is concatenated, but the inserted values may be constants.
- **Potential impact:** Script execution in other players' or admins' sessions.
- **Recommended remediation:** Render values through Jinja2 templates with autoescaping ({{ value }}) instead of building HTML with string concatenation or f-strings; never mark user data |safe.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `f08516e04e70d90c`

### SRA-018: hardcoded password funcarg

- **Location:** `tests/test_smoke.py:5`
- **Verdict:** likely-false-positive
- **Severity / confidence:** low / high
- **Category / STRIDE:** hardcoded-secret / Spoofing, Tampering
- **STRIDE reasoning:** Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any user_id (Spoofing) and alters its contents (Tampering).
- **Reported by:** bandit B106 (CWE-259)
- **Explanation:** Possible hardcoded password: 'test-only-secret'
- **Code:** `app.config.update(TESTING=True, SECRET_KEY='test-only-secret')`
- **Evidence:**
  - bandit B106 (severity LOW, confidence MEDIUM)
  - Context reviewed: tests/test_smoke.py lines 4-5 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** Log in as any user, including admin, without a password.
- **Recommended remediation:** Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32).
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `1d4e4b242f79fe8f`

### SRA-019: assert used

- **Location:** `tests/test_smoke.py:8`
- **Verdict:** likely-false-positive
- **Severity / confidence:** info / high
- **Category / STRIDE:** other / Tampering
- **STRIDE reasoning:** No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.
- **Reported by:** bandit B101 (CWE-703)
- **Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Code:** `assert response.status_code == 200`
- **Evidence:**
  - bandit B101 (severity LOW, confidence HIGH)
  - Context reviewed: tests/test_smoke.py lines 4-8 (enclosing function).
  - Located in test code, which is not deployed.
- **Potential impact:** See the scanner message.
- **Recommended remediation:** See the scanner message and the rule documentation.
- **Human-review status:** pending-human-review
- **Fingerprint (for a false-positive record):** `deced7fc874fd75f`

## How to act on this report

1. Confirm each **actionable** finding and open a Security finding issue for it.
2. Check **needs-review** findings by reading the code; promote or dismiss them.
3. To record a false positive, add its fingerprint, rule_id and file to `security_agent/false_positives.json` with your reason and name, in a pull request that another member approves.
