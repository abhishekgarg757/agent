"""
DevOps Incident Copilot — Main Agent
======================================
Detects CI failures, analyzes logs, correlates commits, and optionally
creates GitHub issues and sends Slack alerts — all guarded by strict rules.

HOW TO RUN
----------
  export GITHUB_TOKEN=ghp_your_token
  export GITHUB_REPO=owner/repository-name
  export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/xxx  # optional

  # Safe test (no real actions):
  export COPILOT_DRY_RUN=true
  python agent.py

  # Interactive mode (asks before each action — DEFAULT):
  export COPILOT_INTERACTIVE=true
  python agent.py
"""

import os
import re
import sys
import textwrap
from datetime import datetime, timezone
from typing import Optional

import requests

from guardrails import (
    CONFIG,
    GuardrailViolation,
    rule_no_action_in_dry_run,
    rule_confidence_gate,
    rule_human_confirmation,
    rule_no_duplicate_issues,
    rule_issue_cap,
    rule_slack_cap,
    rule_scope_check,
    rule_no_assumption,
    rule_missing_credentials,
)

GITHUB_API = "https://api.github.com"
LOG_FILE   = "logs/app.log"

ERROR_PATTERNS = [
    r"ZeroDivisionError",
    r"division by zero",
    r"Traceback \(most recent call last\)",
    r"\[ERROR\]",
    r"\[CRITICAL\]",
    r"HTTP/1\.[01]\" 5\d\d",
]

CONFIDENCE_WEIGHTS = {
    "ci_failed":           30,
    "error_in_logs":       25,
    "commit_near_failure": 20,
    "error_type_known":    15,
    "endpoint_identified": 10,
}


# ── Step 0: Pre-flight ────────────────────────────

def preflight():
    print("\n" + "="*60)
    print("  DevOps Incident Copilot — Pre-flight Check")
    print("="*60)
    rule_missing_credentials(["GITHUB_TOKEN", "GITHUB_REPO"])
    if not os.getenv("SLACK_WEBHOOK_URL"):
        print("⚠️  SLACK_WEBHOOK_URL not set — Slack notifications will be skipped.")
    repo = os.getenv("GITHUB_REPO", "")
    if "/" not in repo:
        print("❌ GITHUB_REPO must be in format 'owner/repo-name'")
        sys.exit(1)
    print(f"  Repository : {repo}")
    print(f"  Dry run    : {CONFIG.dry_run}")
    print(f"  Interactive: {CONFIG.require_human_confirmation}")
    print("="*60 + "\n")


# ── Step 1: Detect Incident ───────────────────────

def fetch_latest_workflow_run() -> Optional[dict]:
    print("📡 [Step 1] Fetching latest GitHub Actions workflow run...")
    token = os.getenv("GITHUB_TOKEN")
    repo  = os.getenv("GITHUB_REPO")
    url   = f"{GITHUB_API}/repos/{repo}/actions/runs?per_page=1&branch=main"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        resp = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.ConnectionError:
        print("❌ Cannot reach GitHub API. Check your internet connection.")
        print("   → Manual action required: check CI status at github.com\n")
        return None

    if resp.status_code == 401:
        print("❌ GitHub token invalid or expired (HTTP 401).")
        print("   → Re-generate with 'repo' and 'actions:read' scopes.\n")
        return None
    if resp.status_code == 404:
        print(f"❌ Repository '{repo}' not found (HTTP 404).")
        print("   → Verify GITHUB_REPO format: owner/repo-name\n")
        return None
    if resp.status_code != 200:
        print(f"❌ Unexpected GitHub API response: HTTP {resp.status_code}\n")
        return None

    runs = resp.json().get("workflow_runs", [])
    if not runs:
        print("ℹ️  No workflow runs found on branch 'main'. Nothing to analyze.\n")
        return None

    run = runs[0]
    print(f"   Run ID     : {run.get('id')}")
    print(f"   Status     : {run.get('status')}")
    print(f"   Conclusion : {run.get('conclusion')}")
    print(f"   URL        : {run.get('html_url', '')}\n")
    return run


def is_failed_run(run: dict) -> bool:
    status     = run.get("status")
    conclusion = run.get("conclusion")
    if status != "completed":
        print(f"ℹ️  Workflow is still '{status}' — re-run once it completes.\n")
        return False
    if conclusion == "failure":
        print("🔴 CI pipeline FAILED. Proceeding with incident analysis.\n")
        return True
    print(f"✅ Latest run concluded: '{conclusion}' — no incident.\n")
    return False


# ── Step 2: Gather Context ────────────────────────

def fetch_recent_commits() -> list:
    print(f"📦 [Step 2a] Fetching last {CONFIG.commits_to_fetch} commits...")
    token = os.getenv("GITHUB_TOKEN")
    repo  = os.getenv("GITHUB_REPO")
    url   = f"{GITHUB_API}/repos/{repo}/commits?per_page={CONFIG.commits_to_fetch}&sha=main"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code != 200:
            print(f"⚠️  Could not fetch commits (HTTP {resp.status_code}). Skipping.\n")
            return []
        commits = resp.json()
        for c in commits:
            sha = c["sha"][:7]
            msg = c["commit"]["message"].splitlines()[0][:72]
            author = c["commit"]["author"]["name"]
            date   = c["commit"]["author"]["date"][:10]
            print(f"   [{sha}] {date} — {author}: {msg}")
        print()
        return commits
    except Exception as e:
        print(f"⚠️  Exception fetching commits: {e}\n")
        return []


def read_log_file() -> list:
    print(f"📋 [Step 2b] Reading log file: {LOG_FILE}")
    if not os.path.exists(LOG_FILE):
        print(f"⚠️  Log file '{LOG_FILE}' not found — manual review required.\n")
        return []
    try:
        with open(LOG_FILE, "r") as f:
            lines = f.readlines()
        tail = lines[-CONFIG.max_log_lines:]
        print(f"   Read {len(lines)} total lines, analyzing last {len(tail)}.\n")
        return tail
    except PermissionError:
        print(f"❌ Permission denied reading '{LOG_FILE}'.\n")
        return []


def extract_error_details(log_lines: list) -> dict:
    print("🔍 [Step 2c] Extracting error details from logs...")
    error_type = endpoint = http_status = None
    error_lines = []
    error_count = 0

    for line in log_lines:
        if "ZeroDivisionError" in line:
            error_type = "ZeroDivisionError"
            error_count += 1
        ep = re.search(r"on (/\w+) endpoint", line)
        if ep and not endpoint:
            endpoint = ep.group(1)
        st = re.search(r'HTTP/1\.[01]" (\d{3})', line)
        if st and st.group(1).startswith("5"):
            http_status = st.group(1)
        for p in ERROR_PATTERNS:
            if re.search(p, line, re.IGNORECASE):
                error_lines.append(line.rstrip())
                break

    seen, unique = set(), []
    for l in error_lines:
        if l not in seen:
            seen.add(l)
            unique.append(l)

    print(f"   Error type  : {error_type or 'NOT DETECTED'}")
    print(f"   Endpoint    : {endpoint or 'NOT DETECTED'}")
    print(f"   HTTP status : {http_status or 'NOT DETECTED'}")
    print(f"   Error events: {error_count}\n")

    return {
        "error_type":  error_type,
        "endpoint":    endpoint,
        "http_status": http_status,
        "error_count": error_count,
        "error_lines": unique[:10],
    }


# ── Step 3: Analyze ───────────────────────────────

def compute_confidence(ci_failed: bool, error_details: dict, commits: list) -> int:
    score = 0
    if ci_failed:                                  score += CONFIDENCE_WEIGHTS["ci_failed"]
    if error_details.get("error_count", 0) > 0:   score += CONFIDENCE_WEIGHTS["error_in_logs"]
    if commits:                                    score += CONFIDENCE_WEIGHTS["commit_near_failure"]
    if error_details.get("error_type"):            score += CONFIDENCE_WEIGHTS["error_type_known"]
    if error_details.get("endpoint"):              score += CONFIDENCE_WEIGHTS["endpoint_identified"]
    return min(score, 100)


def analyze_incident(run: dict, commits: list, error_details: dict) -> dict:
    print("🧠 [Step 3] Analyzing incident...\n")
    error_type = error_details.get("error_type")
    endpoint   = error_details.get("endpoint")

    if error_type == "ZeroDivisionError" and endpoint:
        root_cause = (
            f"ZeroDivisionError raised in the '{endpoint}' endpoint. "
            f"The application divides by a denominator of 0 without validation, "
            f"causing unhandled exceptions and HTTP 500 responses."
        )
        suggested_fix = (
            f"In app.py → '{endpoint}': validate denominator != 0 before dividing. "
            f"Return HTTP 400 with a descriptive error when denominator is 0."
        )
        impacted_component = f"Flask endpoint: {endpoint}"
    elif error_type:
        root_cause         = f"{error_type} detected. Endpoint unknown — manual review recommended."
        suggested_fix      = "Review logs manually to identify the exact code path."
        impacted_component = "Flask application (endpoint unknown)"
    else:
        root_cause         = "Could not be determined — manual review required. No matching errors in logs."
        suggested_fix      = "Inspect application logs and CI job output directly."
        impacted_component = "Unknown — manual review required"

    commit_correlation = (
        "No recent commits found — cannot correlate." if not commits else
        f"[{commits[0]['sha'][:7]}] {commits[0]['commit']['message'].splitlines()[0][:70]} "
        f"by {commits[0]['commit']['author']['name']} on {commits[0]['commit']['author']['date'][:10]}"
    )

    confidence = compute_confidence(True, error_details, commits)

    print(f"   Root cause  : {root_cause[:80]}...")
    print(f"   Component   : {impacted_component}")
    print(f"   Confidence  : {confidence}%\n")

    return {
        "run_id": run.get("id"), "run_url": run.get("html_url", ""),
        "run_created_at": run.get("created_at", ""),
        "root_cause": root_cause, "impacted_component": impacted_component,
        "suggested_fix": suggested_fix, "confidence": confidence,
        "commit_correlation": commit_correlation, "error_details": error_details,
    }


# ── Step 4a: GitHub Issue ─────────────────────────

def fetch_open_issue_titles() -> list:
    token = os.getenv("GITHUB_TOKEN")
    repo  = os.getenv("GITHUB_REPO")
    url   = f"{GITHUB_API}/repos/{repo}/issues?state=open&per_page=20"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            return [i["title"] for i in resp.json()]
    except Exception:
        pass
    return []


def build_issue_body(analysis: dict) -> str:
    error_lines_md = "\n".join(analysis["error_details"]["error_lines"]) or "No error lines captured."
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return textwrap.dedent(f"""
    ## 🚨 Incident Summary

    | Field | Value |
    |---|---|
    | **Detected at** | {ts} |
    | **CI Run** | [View run]({analysis.get('run_url','N/A')}) |
    | **Confidence** | {analysis['confidence']}% |
    | **Impacted component** | `{analysis['impacted_component']}` |

    ---

    ## 🔍 Root Cause
    {analysis['root_cause']}

    ## 🛠 Suggested Fix
    {analysis['suggested_fix']}

    ## 📦 Commit Correlation
    {analysis.get('commit_correlation', 'N/A')}

    ## 📋 Error Log Excerpt
    ```
    {error_lines_md}
    ```

    ---
    > *Created by DevOps Incident Copilot. Confidence: {analysis['confidence']}%.*
    > *Verify root cause manually before applying any fix.*
    """).strip()


def create_github_issue(analysis: dict, issues_created: list) -> bool:
    print("🐙 [Step 4a] Preparing GitHub issue creation...")
    error_type = analysis["error_details"].get("error_type") or "Unknown Error"
    title = f"🚨 Incident Detected: {error_type} on {analysis['impacted_component']}"

    try:
        rule_no_action_in_dry_run(f"Create GitHub issue: '{title}'")
    except GuardrailViolation:
        return False
    try:
        rule_confidence_gate("create GitHub issue", analysis["confidence"], CONFIG.min_confidence_for_auto_issue)
    except GuardrailViolation:
        print("   Review the incident report and create the issue manually if needed.")
        return False
    try:
        rule_no_duplicate_issues(fetch_open_issue_titles(), title)
    except GuardrailViolation:
        return False
    try:
        rule_issue_cap(len(issues_created))
    except GuardrailViolation:
        return False
    if not rule_human_confirmation("Create GitHub Issue", f"{title} | {analysis['confidence']}%"):
        return False

    token = os.getenv("GITHUB_TOKEN")
    repo  = os.getenv("GITHUB_REPO")
    try:
        resp = requests.post(
            f"{GITHUB_API}/repos/{repo}/issues",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            json={"title": title, "body": build_issue_body(analysis), "labels": ["incident", "automated"]},
            timeout=10,
        )
        if resp.status_code == 201:
            url = resp.json().get("html_url", "")
            print(f"   ✅ GitHub issue created: {url}\n")
            issues_created.append(url)
            return True
        else:
            print(f"   ❌ Failed (HTTP {resp.status_code}): {resp.text[:200]}\n")
            return False
    except Exception as e:
        print(f"   ❌ Exception: {e}\n")
        return False


# ── Step 4b: Slack Notification ───────────────────

def send_slack_notification(analysis: dict, slack_sent: list) -> bool:
    print("💬 [Step 4b] Preparing Slack notification...")
    webhook_url = os.getenv("SLACK_WEBHOOK_URL")
    if not webhook_url:
        print("   ⚠️  SLACK_WEBHOOK_URL not configured — skipping.\n")
        return False
    try:
        rule_no_action_in_dry_run("Send Slack notification")
    except GuardrailViolation:
        return False
    try:
        rule_confidence_gate("send Slack alert", analysis["confidence"], CONFIG.min_confidence_for_slack)
    except GuardrailViolation:
        return False
    try:
        rule_slack_cap(len(slack_sent))
    except GuardrailViolation:
        return False

    error_type = analysis["error_details"].get("error_type") or "Unknown Error"
    if not rule_human_confirmation(
        "Send Slack Notification",
        f"Alert: {error_type} | Confidence: {analysis['confidence']}%"
    ):
        return False

    message = {
        "text": f"🚨 *Incident Detected* — {error_type}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": f"🚨 Incident: {error_type}", "emoji": True}},
            {"type": "section", "fields": [
                {"type": "mrkdwn", "text": f"*Component:*\n`{analysis['impacted_component']}`"},
                {"type": "mrkdwn", "text": f"*Confidence:*\n{analysis['confidence']}%"},
            ]},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Root Cause:*\n{analysis['root_cause']}"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Recommended Action:*\n{analysis['suggested_fix']}"}},
            {"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "🔗 View CI Run"}, "url": analysis.get("run_url", "#")}]},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": "🤖 DevOps Incident Copilot • Verify before acting"}]},
        ],
    }
    try:
        resp = requests.post(webhook_url, json=message, timeout=10)
        if resp.status_code == 200:
            print("   ✅ Slack notification sent.\n")
            slack_sent.append(True)
            return True
        print(f"   ❌ Slack webhook failed (HTTP {resp.status_code})\n")
        return False
    except Exception as e:
        print(f"   ❌ Exception: {e}\n")
        return False


# ── Step 5: Print Report ──────────────────────────

def print_incident_report(analysis: dict, issue_url: Optional[str] = None):
    w = 62
    error_preview = "\n    ".join(analysis["error_details"]["error_lines"][:5]) or "(none captured)"
    confidence_label = (
        "HIGH ✅" if analysis["confidence"] >= 75 else
        "MEDIUM ⚠️  — manual verification recommended" if analysis["confidence"] >= 50 else
        "LOW ❌ — do NOT act without manual review"
    )
    print(f"""
{"="*w}
  🚨 DEVOPS INCIDENT REPORT
  Generated: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
{"="*w}

  CI RUN
  {"─"*50}
  ID      : {analysis['run_id']}
  URL     : {analysis['run_url']}
  Started : {analysis['run_created_at']}

  ROOT CAUSE
  {"─"*50}
  {analysis['root_cause']}

  IMPACTED COMPONENT
  {"─"*50}
  {analysis['impacted_component']}

  SUGGESTED FIX
  {"─"*50}
  {analysis['suggested_fix']}

  CONFIDENCE SCORE
  {"─"*50}
  {analysis['confidence']}% — {confidence_label}

  COMMIT CORRELATION
  {"─"*50}
  {analysis['commit_correlation']}

  ERROR LOG EXCERPT
  {"─"*50}
    {error_preview}

  ACTIONS TAKEN
  {"─"*50}
  GitHub Issue : {issue_url or 'Not created (see guardrail output above)'}
  Slack Alert  : {'Sent' if os.getenv('SLACK_WEBHOOK_URL') else 'Skipped (no webhook configured)'}

{"="*w}
  ⚠️  DISCLAIMER: AI-generated report. Verify manually before
  modifying any production system.
{"="*w}
""")


# ── Main ──────────────────────────────────────────

def main():
    issues_created: list = []
    slack_sent: list     = []

    preflight()

    run = fetch_latest_workflow_run()
    if run is None:
        print("❌ Could not retrieve workflow run. Manual check required.")
        sys.exit(0)
    if not is_failed_run(run):
        sys.exit(0)

    commits       = fetch_recent_commits()
    log_lines     = read_log_file()
    error_details = extract_error_details(log_lines)

    if not log_lines and not error_details.get("error_type"):
        print("⚠️  WARNING: No log data and no detectable error type.")
        print("   Confidence will be very low. Manual investigation recommended.\n")

    analysis = analyze_incident(run, commits, error_details)

    issue_url = None
    if create_github_issue(analysis, issues_created):
        issue_url = issues_created[-1] if issues_created else None

    send_slack_notification(analysis, slack_sent)
    print_incident_report(analysis, issue_url)


if __name__ == "__main__":
    main()
