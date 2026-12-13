"""Merge findings that describe the same problem, reported by different tools or rules."""
from __future__ import annotations

from .models import SEVERITY_ORDER, Finding
from .stride import category_for

LINE_WINDOW = 2   # findings this close together, same file and category, are the same issue

TOOL_PREFERENCE = {"semgrep": 0, "bandit": 1, "pip-audit": 2}  # semgrep messages are app-specific


def correlate(findings: list[Finding]) -> list[Finding]:
    groups: list[list[Finding]] = []
    for f in sorted(findings, key=lambda x: (x.file, x.line)):
        cat = category_for(f.cwe)
        for g in groups:
            head = g[0]
            same_issue = (
                head.file == f.file
                and category_for(head.cwe) == cat
                and (abs(head.line - f.line) <= LINE_WINDOW if cat != "vulnerable-dependency"
                     else head.rule_id == f.rule_id)
            )
            if same_issue:
                g.append(f)
                break
        else:
            groups.append([f])

    merged = []
    for g in groups:
        g.sort(key=lambda x: TOOL_PREFERENCE.get(x.tool, 9))
        primary = g[0]
        seen, sources = set(), []
        for x in g:
            key = (x.tool, x.rule_id, x.line)
            if key not in seen:
                seen.add(key)
                sources.append({"tool": x.tool, "rule_id": x.rule_id, "line": x.line, "fingerprint": x.fingerprint()})
        primary.sources = sources
        primary.evidence = list(dict.fromkeys(e for x in g for e in x.evidence))
        primary.scanner_severity = max((x.scanner_severity for x in g), key=lambda s: SEVERITY_ORDER.get(s, 0))
        primary.line = min(x.line for x in g)
        primary.end_line = max(x.end_line or x.line for x in g)
        if len({x.tool for x in g}) > 1:
            primary.evidence.append(f"Reported independently by {len({x.tool for x in g})} tools "
                                    f"({', '.join(sorted({x.tool for x in g}))}).")
        merged.append(primary)
    return merged
