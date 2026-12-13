"""Write the review as JSON (for tools) and Markdown (for people)."""
from __future__ import annotations

import json
from pathlib import Path

from .models import SEVERITY_ORDER

VERDICT_ORDER = {"actionable": 0, "needs-review": 1, "likely-false-positive": 2}
STATUS_ICON = {"ok": "✅", "partial": "⚠️", "skipped": "➖", "unavailable": "❌", "error": "❌"}


def sort_key(f):
    return (VERDICT_ORDER.get(f.verdict, 9), -SEVERITY_ORDER.get(f.severity, 0), f.file, f.line)


def write_json(path: Path, meta, scanners, findings, suppressed, fp_problems, ai):
    data = {
        "meta": meta,
        "scanners": scanners,
        "not_scanned": [s for s in scanners if s["status"] in ("unavailable", "error", "partial")],
        "false_positive_store_problems": fp_problems,
        "ai_assistance": ai,
        "summary": summary(findings, suppressed),
        "findings": [f.to_dict() for f in sorted(findings, key=sort_key)],
        "suppressed_known_false_positives": [f.to_dict() for f in suppressed],
    }
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def summary(findings, suppressed):
    s = {"total": len(findings), "suppressed_known_false_positives": len(suppressed)}
    for f in findings:
        s[f.verdict] = s.get(f.verdict, 0) + 1
        s[f"severity_{f.severity}"] = s.get(f"severity_{f.severity}", 0) + 1
    return s


def write_markdown(path: Path, meta, scanners, findings, suppressed, fp_problems, ai):
    L = []
    L.append("# Security review report")
    L.append("")
    L.append("> **This report assists a human reviewer. It does not approve, block, modify or merge anything.** "
             "Every finding stays `pending-human-review` until a team member confirms it or records it as a "
             "false positive.")
    L.append("")
    L.append(f"- **Compared:** `{meta['base']}` → `{meta['head']}`")
    L.append(f"- **Changed files reviewed:** {', '.join(f'`{x}`' for x in meta['changed_files']) or 'none'}")
    L.append(f"- **Changed lines in scope:** {meta['changed_lines']}")
    L.append(f"- **Generated:** {meta['generated_at']}")
    L.append("")
    L.append("## Scanner coverage")
    L.append("")
    L.append("| Tool | Status | Details |")
    L.append("|---|---|---|")
    for s in scanners:
        L.append(f"| {s['tool']} | {STATUS_ICON.get(s['status'], '')} {s['status']} | {s['detail'] or '-'} |")
    L.append(f"| AI second opinion | {STATUS_ICON.get(ai['status'], '')} {ai['status']} | {ai['detail']} |")
    missing = [s for s in scanners if s["status"] in ("unavailable", "error", "partial")]
    if missing:
        L.append("")
        L.append("**Not fully scanned:** " + "; ".join(f"{s['tool']} ({s['status']}: {s['detail']})" for s in missing)
                 + ". Review these areas manually.")
    for p in fp_problems:
        L.append(f"\n⚠️ False-positive store: {p}")
    L.append("")
    sm = summary(findings, suppressed)
    L.append("## Summary")
    L.append("")
    L.append(f"| Actionable | Needs review | Likely false positive | Known false positive (suppressed) |")
    L.append("|---|---|---|---|")
    L.append(f"| {sm.get('actionable', 0)} | {sm.get('needs-review', 0)} | {sm.get('likely-false-positive', 0)} "
             f"| {len(suppressed)} |")
    L.append("")
    L.append("## Findings")
    if not findings:
        L.append("\nNo findings on the changed lines.")
    for f in sorted(findings, key=sort_key):
        lines = f"{f.line}" if not f.end_line or f.end_line == f.line else f"{f.line}-{f.end_line}"
        L.append("")
        L.append(f"### {f.id}: {f.title}")
        L.append("")
        L.append(f"- **Location:** `{f.file}:{lines}`")
        L.append(f"- **Verdict:** {f.verdict}")
        L.append(f"- **Severity / confidence:** {f.severity} / {f.confidence}")
        L.append(f"- **Category / STRIDE:** {f.category} / {', '.join(f.stride)}")
        L.append(f"- **STRIDE reasoning:** {f.stride_reasoning}")
        L.append(f"- **Reported by:** {', '.join(s['tool'] + ' ' + s['rule_id'] for s in f.sources)}"
                 + (f" ({f.cwe})" if f.cwe else ""))
        L.append(f"- **Explanation:** {f.message}")
        if f.code:
            L.append(f"- **Code:** `{f.code.strip()[:200]}`")
        L.append("- **Evidence:**")
        L.extend(f"  - {e}" for e in f.evidence)
        L.append(f"- **Potential impact:** {f.impact}")
        L.append(f"- **Recommended remediation:** {f.remediation}")
        if f.ai_note:
            L.append(f"- **{f.ai_note}**")
        L.append(f"- **Human-review status:** {f.human_review_status}")
        L.append(f"- **Fingerprint (for a false-positive record):** `{f.fingerprint()}`")
    if suppressed:
        L.append("")
        L.append("## Known false positives (human-approved, suppressed)")
        L.append("")
        for f in suppressed:
            L.append(f"- `{f.file}:{f.line}` {f.rule_id}: {f.title}. {f.evidence[-1]}")
    L.append("")
    L.append("## How to act on this report")
    L.append("")
    L.append("1. Confirm each **actionable** finding and open a Security finding issue for it.")
    L.append("2. Check **needs-review** findings by reading the code; promote or dismiss them.")
    L.append("3. To record a false positive, add its fingerprint, rule_id and file to "
             "`security_agent/false_positives.json` with your reason and name, in a pull request that "
             "another member approves.")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
