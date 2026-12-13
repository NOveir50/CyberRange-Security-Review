"""Map findings to a security category and STRIDE, with the reasoning written out.

The mapping is by CWE. Each entry explains WHY the weakness falls under those
STRIDE categories, so a reviewer can check the reasoning instead of trusting a label.
"""
from __future__ import annotations

CATALOG = {
    "CWE-89": dict(
        category="sql-injection", base="high",
        stride=["Tampering", "Information Disclosure", "Elevation of Privilege"],
        why="User input changes the structure of the SQL query: the attacker can read rows they should not see "
            "(Information Disclosure), modify data (Tampering) and bypass login or role checks that rely on the query "
            "(Elevation of Privilege).",
        impact="Read or modify any table, including users and flag hashes; log in without a password.",
        fix="Use parameterised queries with ? placeholders and pass values separately; never build SQL with f-strings, % or +."),
    "CWE-79": dict(
        category="cross-site-scripting", base="medium",
        stride=["Tampering", "Spoofing", "Information Disclosure"],
        why="Injected script runs in other users' browsers: it alters the page they see (Tampering), performs actions "
            "as them (Spoofing) and can read data shown to them (Information Disclosure).",
        impact="Script execution in other players' or admins' sessions.",
        fix="Render values through Jinja2 templates with autoescaping ({{ value }}) instead of building HTML with "
            "string concatenation or f-strings; never mark user data |safe."),
    "CWE-22": dict(
        category="path-traversal", base="high",
        stride=["Information Disclosure"],
        why="A ../ path makes the server read files outside the upload folder, disclosing source code, the database "
            "or secrets (Information Disclosure).",
        impact="Download of arbitrary files readable by the app, e.g. app.py or instance/cyberrange.sqlite.",
        fix="Use werkzeug.utils.safe_join (or send_from_directory) and reject paths that resolve outside the upload folder."),
    "CWE-915": dict(
        category="mass-assignment", base="high",
        stride=["Elevation of Privilege", "Tampering"],
        why="A privilege field is taken from the request: a normal user grants themselves a higher role "
            "(Elevation of Privilege) by modifying their own user record (Tampering).",
        impact="Any registered user becomes admin or author.",
        fix="Never accept privilege fields from user input; allow-list the editable fields and change roles only "
            "through an admin-only route."),
    "CWE-94": dict(
        category="debug-mode", base="high",
        stride=["Elevation of Privilege"],
        why="The Werkzeug debugger executes Python sent from the browser; anyone who reaches it runs code as the "
            "server (Elevation of Privilege).",
        impact="Remote code execution on the host if the debugger is reachable.",
        fix="Never run with debug=True outside local development; control it with an environment variable that "
            "defaults to off."),
    "CWE-798": dict(
        category="hardcoded-secret", base="high",
        stride=["Spoofing", "Tampering"],
        why="Flask signs the session cookie with SECRET_KEY. Knowing the key, an attacker forges a cookie for any "
            "user_id (Spoofing) and alters its contents (Tampering).",
        impact="Log in as any user, including admin, without a password.",
        fix="Require SECRET_KEY from the environment and refuse to start without it; generate it with secrets.token_hex(32)."),
    "CWE-1395": dict(
        category="vulnerable-dependency", base="medium",
        stride=[],  # decided per advisory below
        why="",
        impact="Depends on the advisory; see the evidence.",
        fix="Upgrade the package to a fixed version listed in the evidence and re-run the tests."),
}
CATALOG["CWE-489"] = CATALOG["CWE-94"]   # semgrep debug rule reports CWE-489
CATALOG["CWE-259"] = CATALOG["CWE-798"]

GENERIC = dict(
    category="other", base="medium", stride=["Tampering"],
    why="No specific mapping for this weakness; Tampering is a placeholder. The reviewer must confirm the category.",
    impact="See the scanner message.", fix="See the scanner message and the rule documentation.")


def category_for(cwe: str) -> str:
    return CATALOG.get(cwe, GENERIC)["category"]


def dependency_stride(text: str) -> tuple[list, str]:
    t = text.lower()
    stride, why = [], []
    if any(k in t for k in ("sign", "key", "session", "authent", "spoof")):
        stride.append("Spoofing"); why.append("the advisory concerns signing keys / authentication")
    if any(k in t for k in ("disclos", "leak", "expos", "read")):
        stride.append("Information Disclosure"); why.append("the advisory mentions data exposure")
    if any(k in t for k in ("denial", "dos", "exhaust", "crash", "hang")):
        stride.append("Denial of Service"); why.append("the advisory mentions resource exhaustion or crashes")
    if any(k in t for k in ("inject", "execut", "bypass", "smuggl", "tamper")):
        stride.append("Tampering"); why.append("the advisory mentions injection, bypass or request manipulation")
    if not stride:
        stride, why = ["Tampering"], ["no keyword matched; reviewer must confirm from the advisory"]
    return stride, "Derived from the advisory text: " + "; ".join(why) + "."


def classify(f) -> None:
    entry = CATALOG.get(f.cwe, GENERIC)
    f.category = entry["category"]
    f.severity = entry["base"]
    f.impact = entry["impact"]
    f.remediation = entry["fix"]
    if f.cwe == "CWE-1395":
        f.stride, f.stride_reasoning = dependency_stride(f.message)
    else:
        f.stride, f.stride_reasoning = list(entry["stride"]), entry["why"]
