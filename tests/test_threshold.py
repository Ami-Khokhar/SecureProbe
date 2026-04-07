"""Tests for ResultCollector.evaluate_threshold.

Covers:
- Returns False when fail_on is None regardless of findings
- Returns True when a finding exactly meets the threshold
- Returns True when a finding exceeds the threshold (more severe than fail_on)
- Returns False when all findings are below the threshold
- Returns False when the findings list is empty
"""

from __future__ import annotations

import pytest

from securepro.models import Finding, ReproductionStep
from securepro.result_collector import ResultCollector


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_finding(severity: str, title: str = "Test Finding") -> Finding:
    """Return a minimal Finding with the given severity."""
    return Finding(
        title=title,
        severity=severity,  # type: ignore[arg-type]
        category="test",
        affected_endpoint="GET /api/test",
        description="A test finding.",
        reproduction=ReproductionStep(
            method="GET",
            url="https://example.com/api/test",
            headers={},
            body=None,
            expected_result="200 OK",
            actual_result="200 OK",
        ),
        recommendation="No action needed.",
    )


# ── Test class ─────────────────────────────────────────────────────────────────


class TestEvaluateThreshold:
    """Unit tests for ResultCollector.evaluate_threshold."""

    def test_evaluate_threshold_none_returns_false(self):
        """evaluate_threshold returns False when fail_on is None, regardless of
        how many findings are present."""
        collector = ResultCollector()
        assert collector.evaluate_threshold([], None) is False

    def test_evaluate_threshold_returns_true_when_finding_meets_threshold(self):
        """evaluate_threshold returns True when at least one finding has a severity
        that exactly matches the fail_on threshold."""
        collector = ResultCollector()
        findings = [make_finding("high")]
        assert collector.evaluate_threshold(findings, "high") is True

    def test_evaluate_threshold_returns_true_when_finding_exceeds_threshold(self):
        """evaluate_threshold returns True when at least one finding has a severity
        more severe than the fail_on threshold (critical > high)."""
        collector = ResultCollector()
        findings = [make_finding("critical")]
        assert collector.evaluate_threshold(findings, "high") is True

    def test_evaluate_threshold_returns_false_when_all_below(self):
        """evaluate_threshold returns False when every finding's severity is strictly
        below the fail_on threshold."""
        collector = ResultCollector()
        findings = [make_finding("low"), make_finding("info")]
        assert collector.evaluate_threshold(findings, "high") is False

    def test_evaluate_threshold_returns_false_on_empty_findings(self):
        """evaluate_threshold returns False when the findings list is empty, even
        when a fail_on threshold is specified."""
        collector = ResultCollector()
        assert collector.evaluate_threshold([], "high") is False
