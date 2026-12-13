"""Optional AI second opinion on each finding.

Runs only when ANTHROPIC_API_KEY is set. The model's answer is stored as a labelled
note (ai_note) for the human reviewer. It never changes the verdict, severity or
human-review status, and any error simply skips this step.
"""
from __future__ import annotations

import json
import os
import urllib.request

API_URL = "https://api.anthropic.com/v1/messages"
MAX_FINDINGS = 15

PROMPT = """You are helping a human reviewer triage a static-analysis finding in a Flask app.
Finding: {title} ({rule}) at {file}:{line}
Scanner message: {message}
Agent verdict: {verdict}
Code context:
```python
{context}
```
In at most 3 sentences: is this a real, exploitable issue in this context or a false positive, and why?
Start with one word: REAL, FALSE-POSITIVE, or UNSURE."""


def _ask(prompt: str, key: str, model: str) -> str:
    body = json.dumps({"model": model, "max_tokens": 300,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(API_URL, data=body, headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.loads(r.read())
    return "".join(b.get("text", "") for b in data.get("content", [])).strip()


def annotate(findings, contexts: dict, ask=_ask) -> dict:
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        return {"status": "skipped", "detail": "ANTHROPIC_API_KEY not set; AI second opinion not produced"}
    model = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")
    done, errors = 0, 0
    for f in findings[:MAX_FINDINGS]:
        try:
            f.ai_note = "AI opinion (not a decision): " + ask(PROMPT.format(
                title=f.title, rule=f.rule_id, file=f.file, line=f.line, message=f.message,
                verdict=f.verdict, context=contexts.get(id(f), f.code)[:4000]), key, model)
            done += 1
        except Exception as e:  # network, quota, bad response: never break the review
            errors += 1
            f.ai_note = f"AI opinion unavailable ({type(e).__name__})."
    skipped = max(0, len(findings) - MAX_FINDINGS)
    return {"status": "ok" if not errors else "partial",
            "detail": f"{done} findings annotated with {model}, {errors} errors, {skipped} not sent (limit {MAX_FINDINGS})"}
