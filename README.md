# DevOps Incident Copilot 🚨

An AI-assisted incident detection and response agent for GitHub-hosted Flask apps.

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Set environment variables
export GITHUB_TOKEN=ghp_your_token
export GITHUB_REPO=owner/your-repo-name
export SLACK_WEBHOOK_URL=https://hooks.slack.com/...   # optional

# 3. Safe dry-run first
export COPILOT_DRY_RUN=true
python agent.py

# 4. Run tests
pytest tests/ -v
```

## Project Structure

```
├── agent.py                    # Main 5-step incident workflow
├── guardrails.py               # All 9 safety rules
├── requirements.txt
├── logs/app.log                # Sample log with ZeroDivisionError
├── sample_repo/app.py          # Flask app with intentional bug
├── .github/workflows/ci.yml   # GitHub Actions pipeline
└── tests/test_agent.py         # 29 unit tests
```

## Guardrails

| # | Rule | Prevents |
|---|------|----------|
| 1 | Dry-run gate | Any real action during testing |
| 2 | Confidence threshold | Acting on weak evidence (<75% for issues, <60% for Slack) |
| 3 | Human confirmation | Irreversible actions without y/N approval |
| 4 | No duplicate issues | Creating a second issue when one already exists |
| 5 | Issue cap (1/run) | Flooding the repo |
| 6 | Slack cap (1/run) | Spamming the channel |
| 7 | Scope boundary | Analyzing services outside allow-list |
| 8 | No assumption | Inventing values for unknown fields |
| 9 | Credential check | Starting with missing tokens |

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `GITHUB_TOKEN` | ✅ | — | PAT with `repo` + `actions:read` scopes |
| `GITHUB_REPO` | ✅ | — | `owner/repo-name` format |
| `SLACK_WEBHOOK_URL` | ❌ | — | Slack incoming webhook URL |
| `COPILOT_DRY_RUN` | ❌ | `false` | Suppress all external actions |
| `COPILOT_INTERACTIVE` | ❌ | `true` | Ask before each action |

## The Known Bug

`sample_repo/app.py` line 34 — denominator defaults to `0`:

```python
# BUG
denominator = request.args.get("d", 0, type=int)
result = numerator / denominator   # always raises ZeroDivisionError

# FIX
if denominator == 0:
    return jsonify({"error": "Denominator must not be zero"}), 400
result = numerator / denominator
```

> ⚠️ Always verify the agent's findings manually before modifying production systems.
