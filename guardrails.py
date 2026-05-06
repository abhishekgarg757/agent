"""
guardrails.py — Agent Safety Rules & Guardrail Engine
======================================================

ALL agent decisions pass through this module before any external action is taken.

GUARDRAIL PHILOSOPHY
--------------------
  • The agent assists humans; it does NOT replace human judgment.
  • When in doubt, STOP and ask — never assume.
  • Destructive or irreversible actions require explicit user confirmation
    unless DRY_RUN mode is on.
  • Confidence must be above a threshold before the agent self-acts.
  • The agent must stay strictly on-scope: incident detection only.
"""

import os
import sys
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class GuardrailConfig:
    # Minimum confidence (0-100) to auto-create a GitHub issue
    min_confidence_for_auto_issue: int = 75

    # Minimum confidence to auto-send a Slack notification
    min_confidence_for_slack: int = 60

    # If True, NO external actions fire — safe for testing
    dry_run: bool = field(
        default_factory=lambda: os.getenv("COPILOT_DRY_RUN", "false").lower() == "true"
    )

    # If True, agent asks y/N before each external action
    require_human_confirmation: bool = field(
        default_factory=lambda: os.getenv("COPILOT_INTERACTIVE", "true").lower() == "true"
    )

    # Max GitHub issues allowed per run (prevents flooding)
    max_issues_per_run: int = 1

    # Max Slack messages per run
    max_slack_messages_per_run: int = 1

    # Always prevent duplicate issues — not configurable
    prevent_duplicate_issues: bool = True

    # Max log lines to read (keeps memory bounded)
    max_log_lines: int = 100

    # Recent commits to fetch for correlation
    commits_to_fetch: int = 5

    # Restrict agent to specific services (empty = no restriction)
    allowed_services: list = field(default_factory=list)


CONFIG = GuardrailConfig()


class GuardrailViolation(Exception):
    """Raised when an agent action is blocked by a guardrail."""
    pass


def rule_no_action_in_dry_run(action_name: str):
    """RULE 1 — DRY RUN GATE: No real actions in dry-run mode."""
    if CONFIG.dry_run:
        print(f"\n[DRY-RUN] Would have executed: {action_name}")
        print("  → No real action taken. Set COPILOT_DRY_RUN=false to enable.\n")
        raise GuardrailViolation(f"DRY_RUN: {action_name} suppressed.")


def rule_confidence_gate(action_name: str, confidence: int, threshold: int):
    """RULE 2 — CONFIDENCE THRESHOLD: Block actions below minimum confidence."""
    if confidence < threshold:
        print(f"\n⚠️  GUARDRAIL: Confidence too low to auto-{action_name}.")
        print(f"   Current confidence : {confidence}%")
        print(f"   Required threshold : {threshold}%")
        print(f"   → Please review the incident report manually and decide.\n")
        raise GuardrailViolation(
            f"Confidence {confidence}% < threshold {threshold}% for {action_name}."
        )


def rule_human_confirmation(action_name: str, summary: str) -> bool:
    """RULE 3 — HUMAN IN THE LOOP: Require y/N before irreversible actions."""
    if not CONFIG.require_human_confirmation:
        return True

    print(f"\n{'─'*55}")
    print(f"🔐 HUMAN CONFIRMATION REQUIRED")
    print(f"   Action  : {action_name}")
    print(f"   Summary : {summary}")
    print(f"{'─'*55}")

    while True:
        answer = input("   Proceed? [y/N]: ").strip().lower()
        if answer in ("y", "yes"):
            print("   ✅ Approved.\n")
            return True
        elif answer in ("n", "no", ""):
            print("   ❌ Rejected. Action skipped.\n")
            return False
        else:
            print("   Please enter y or n.")


def rule_no_duplicate_issues(existing_titles: list, new_title: str):
    """RULE 4 — NO DUPLICATE ISSUES: Block if similar issue already open."""
    if not CONFIG.prevent_duplicate_issues:
        return

    new_lower = new_title.lower()
    for title in existing_titles:
        if any(
            kw in title.lower() and kw in new_lower
            for kw in ["zerodivision", "divide", "500", "crash", "incident"]
        ):
            print(f"\n⚠️  GUARDRAIL: Duplicate issue detected.")
            print(f"   Existing : \"{title}\"")
            print(f"   Proposed : \"{new_title}\"")
            print(f"   → Skipping to avoid spam. Resolve existing issue first.\n")
            raise GuardrailViolation(f"Duplicate: '{title}' already open.")


def rule_issue_cap(issues_created_this_run: int):
    """RULE 5 — ISSUE CAP: Max 1 GitHub issue per run."""
    if issues_created_this_run >= CONFIG.max_issues_per_run:
        print(f"\n⚠️  GUARDRAIL: Issue cap reached ({CONFIG.max_issues_per_run}/run).")
        print(f"   → No further issues will be created this run.\n")
        raise GuardrailViolation("Issue creation cap exceeded.")


def rule_slack_cap(slack_sent_this_run: int):
    """RULE 6 — SLACK CAP: Max 1 Slack message per run."""
    if slack_sent_this_run >= CONFIG.max_slack_messages_per_run:
        raise GuardrailViolation("Slack message cap exceeded.")


def rule_scope_check(service_name: Optional[str]):
    """RULE 7 — SCOPE BOUNDARY: Only act on allowed services."""
    if CONFIG.allowed_services and service_name:
        if service_name not in CONFIG.allowed_services:
            print(f"\n⚠️  GUARDRAIL: '{service_name}' is out of scope.")
            print(f"   Allowed: {CONFIG.allowed_services}\n")
            raise GuardrailViolation(f"Out-of-scope: {service_name}")


def rule_no_assumption(field_name: str, value):
    """RULE 8 — NO ASSUMPTION: Never invent values for unknown fields."""
    if value is None or value == "" or value == "unknown":
        print(f"\n⚠️  GUARDRAIL: Cannot determine '{field_name}' from data.")
        print(f"   → Agent will NOT guess. Please inspect logs manually.\n")
        raise GuardrailViolation(f"Missing: {field_name}")


def rule_missing_credentials(required_vars: list):
    """RULE 9 — CREDENTIAL CHECK: Fail fast if env vars are missing."""
    missing = [v for v in required_vars if not os.getenv(v)]
    if missing:
        print("\n❌ GUARDRAIL: Missing required environment variables:")
        for v in missing:
            print(f"   • {v}")
        print("\nSet these before running. Example:")
        print("  export GITHUB_TOKEN=ghp_xxx")
        print("  export GITHUB_REPO=owner/repo-name")
        print("  export SLACK_WEBHOOK_URL=https://hooks.slack.com/...\n")
        sys.exit(1)
