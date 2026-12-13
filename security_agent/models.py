"""Common finding format shared by every scanner, the validator and the reports."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Human-review status values. The agent only ever sets "pending" or
# "known-false-positive" (from a human-approved record); people set the rest.
REVIEW_PENDING = "pending-human-review"
REVIEW_KNOWN_FP = "known-false-positive (human-approved)"


@dataclass
class Finding:
    tool: str                      # bandit / semgrep / pip-audit
    rule_id: str                   # scanner rule, e.g. B608
    title: str
    file: str                      # path relative to the repo root
    line: int                      # 0 for dependency findings
    message: str
    scanner_severity: str = "medium"
    cwe: str = ""                  # e.g. CWE-89
    code: str = ""                 # the flagged source line
    end_line: int = 0

    # Filled in by correlation / validation / classification
    id: str = ""
    sources: list = field(default_factory=list)   # every tool+rule that reported it
    verdict: str = "needs-review"  # actionable / likely-false-positive / needs-review
    severity: str = "medium"
    confidence: str = "medium"     # high / medium / low
    category: str = ""
    stride: list = field(default_factory=list)
    stride_reasoning: str = ""
    impact: str = ""
    remediation: str = ""
    evidence: list = field(default_factory=list)
    human_review_status: str = REVIEW_PENDING
    ai_note: str = ""

    def fingerprint(self) -> str:
        """Stable ID for a finding: rule + file + normalised code line.

        Line numbers are left out on purpose, so a false-positive decision still
        matches after unrelated lines above it move.
        """
        normalised = " ".join(self.code.split())
        raw = f"{self.rule_id}|{self.file}|{normalised}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d
