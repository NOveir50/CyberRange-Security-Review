# CyberRange — CTF Competition Platform (Vulnerable Starter)

A deliberately vulnerable Flask application for a Secure Software Development final project.
**Run locally only. Do not deploy this version to the public internet.**

## Setup
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. SQLite database is created automatically.

## Demo accounts
| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Student brief
You are the product security team reviewing CyberRange before production release.
Read `PROJECT_BRIEF.md`. Do not assume the visible interface represents all server-side controls.
Review the routes, database schema, session behavior, templates, API responses, and business logic.

## Safety
Use only localhost or an isolated teaching VM. Do not test against systems you do not own.
Never commit real credentials, tokens, or personal data.

## Team security review
- Workflow (issue → branch → PR → review): see [CONTRIBUTING.md](CONTRIBUTING.md)
- Findings index: [docs/findings/README.md](docs/findings/README.md)
- Threat model: [docs/threat-model/](docs/threat-model/)

## Security review agent

Pull requests are reviewed automatically by the security review agent. See [security_agent/README.md](security_agent/README.md) and [AGENT_CHALLENGE.md](AGENT_CHALLENGE.md).
