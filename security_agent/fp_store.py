"""Human-approved false-positive records.

The agent only READS security_agent/false_positives.json. People add entries
through a normal pull request, so every decision is reviewed and approved like code.

An entry is valid only if it names who approved it, why, and the exact scope:
rule + file + fingerprint of the flagged code line. If the code line changes, the
fingerprint changes and the finding is reported again.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).parent / "false_positives.json"
REQUIRED = ("fingerprint", "rule_id", "file", "reason", "approved_by", "approved_on")


def load(path: Path = DEFAULT_PATH, today: dt.date | None = None):
    """Return (valid_entries_by_fingerprint, problems)."""
    today = today or dt.date.today()
    if not path.exists():
        return {}, []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return {}, [f"could not read {path.name}: {e}; no false positives applied"]
    valid, problems = {}, []
    for i, e in enumerate(data.get("entries", [])):
        missing = [k for k in REQUIRED if not str(e.get(k, "")).strip()]
        if missing:
            problems.append(f"entry {i} ignored: missing {', '.join(missing)}")
            continue
        if e.get("expires"):
            try:
                if dt.date.fromisoformat(e["expires"]) < today:
                    problems.append(f"entry {i} ignored: expired on {e['expires']}")
                    continue
            except ValueError:
                problems.append(f"entry {i} ignored: bad expires date {e['expires']!r}")
                continue
        valid[e["fingerprint"]] = e
    return valid, problems


def match(finding, entries: dict):
    """A record applies only if fingerprint, rule and file all match one of the finding's sources."""
    for s in finding.sources or [{"rule_id": finding.rule_id, "fingerprint": finding.fingerprint()}]:
        e = entries.get(s["fingerprint"])
        if e and e["rule_id"] == s["rule_id"] and e["file"] == finding.file:
            return e
    return None
