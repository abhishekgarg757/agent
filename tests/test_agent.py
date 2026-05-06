"""
tests/test_agent.py — Unit tests for DevOps Incident Copilot
Run with: pytest tests/ -v
"""

import os
import sys
import pytest

os.environ.setdefault("GITHUB_TOKEN", "test-token")
os.environ.setdefault("GITHUB_REPO",  "test-owner/test-repo")

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from agent import extract_error_details, compute_confidence, is_failed_run
from guardrails import (
    GuardrailViolation,
    rule_confidence_gate,
    rule_no_duplicate_issues,
    rule_issue_cap,
    rule_slack_cap,
    rule_scope_check,
    rule_missing_credentials,
)


class TestExtractErrorDetails:
    def test_detects_zero_division_error(self):
        lines = ["2025-05-06 [ERROR] ZeroDivisionError on /divide endpoint\n", "ZeroDivisionError: division by zero\n"]
        assert extract_error_details(lines)["error_type"] == "ZeroDivisionError"

    def test_detects_endpoint(self):
        lines = ["[ERROR] ZeroDivisionError on /divide endpoint | numerator=10\n"]
        assert extract_error_details(lines)["endpoint"] == "/divide"

    def test_detects_http_500(self):
        lines = ['127.0.0.1 - - "GET /divide HTTP/1.1" 500 -\n']
        assert extract_error_details(lines)["http_status"] == "500"

    def test_no_errors_in_clean_logs(self):
        lines = ["[INFO] Health check OK\n", "[INFO] Users endpoint called\n"]
        r = extract_error_details(lines)
        assert r["error_type"] is None and r["error_count"] == 0

    def test_empty_log_returns_none_fields(self):
        r = extract_error_details([])
        assert r["error_type"] is None and r["error_count"] == 0

    def test_error_count_increments(self):
        lines = ["ZeroDivisionError\n"] * 3
        assert extract_error_details(lines)["error_count"] == 3


class TestComputeConfidence:
    def test_full_evidence_gives_100(self):
        ed = {"error_type": "ZeroDivisionError", "endpoint": "/divide", "error_count": 3}
        assert compute_confidence(True, ed, [{"sha": "abc"}]) == 100

    def test_no_evidence_gives_zero(self):
        assert compute_confidence(False, {"error_type": None, "endpoint": None, "error_count": 0}, []) == 0

    def test_partial_evidence(self):
        ed = {"error_type": "ZeroDivisionError", "endpoint": None, "error_count": 1}
        assert compute_confidence(True, ed, []) == 70

    def test_score_capped_at_100(self):
        ed = {"error_type": "ZeroDivisionError", "endpoint": "/divide", "error_count": 999}
        assert compute_confidence(True, ed, [{"sha": "x"}] * 10) <= 100


class TestIsFailedRun:
    def test_completed_failure(self):
        assert is_failed_run({"status": "completed", "conclusion": "failure"}) is True

    def test_completed_success(self):
        assert is_failed_run({"status": "completed", "conclusion": "success"}) is False

    def test_in_progress(self):
        assert is_failed_run({"status": "in_progress", "conclusion": None}) is False

    def test_cancelled(self):
        assert is_failed_run({"status": "completed", "conclusion": "cancelled"}) is False


class TestGuardrails:
    def test_confidence_gate_blocks_below_threshold(self):
        with pytest.raises(GuardrailViolation):
            rule_confidence_gate("create issue", 50, 75)

    def test_confidence_gate_allows_at_threshold(self):
        rule_confidence_gate("create issue", 75, 75)

    def test_duplicate_issue_blocked(self):
        with pytest.raises(GuardrailViolation):
            rule_no_duplicate_issues(["🚨 Incident Detected: ZeroDivisionError"], "🚨 Incident Detected: ZeroDivisionError")

    def test_unrelated_issue_not_blocked(self):
        rule_no_duplicate_issues(["JIRA: Update sprint board"], "🚨 Incident Detected: ZeroDivisionError")

    def test_issue_cap_blocks(self):
        with pytest.raises(GuardrailViolation):
            rule_issue_cap(1)

    def test_issue_cap_allows(self):
        rule_issue_cap(0)

    def test_slack_cap_blocks(self):
        with pytest.raises(GuardrailViolation):
            rule_slack_cap(1)

    def test_scope_check_blocks_out_of_scope(self):
        import guardrails
        guardrails.CONFIG.allowed_services = ["payments-service"]
        with pytest.raises(GuardrailViolation):
            rule_scope_check("auth-service")
        guardrails.CONFIG.allowed_services = []

    def test_scope_check_allows_in_scope(self):
        import guardrails
        guardrails.CONFIG.allowed_services = ["payments-service"]
        rule_scope_check("payments-service")
        guardrails.CONFIG.allowed_services = []

    def test_missing_credentials_exits(self):
        original = os.environ.pop("GITHUB_TOKEN", None)
        try:
            with pytest.raises(SystemExit):
                rule_missing_credentials(["GITHUB_TOKEN"])
        finally:
            if original:
                os.environ["GITHUB_TOKEN"] = original
