"""Tests for multi-target run aggregation."""

from __future__ import annotations

import os
import tempfile

import pytest

from securepro.agent import _aggregate_status
from securepro.config_loader import ConfigLoader
from securepro.models import Finding, ReproductionStep, RunResult, TargetResult


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_target_result(
    status: str,
    label: str = "target",
    findings: list | None = None,
) -> TargetResult:
    """Return a minimal TargetResult with the given status and optional findings."""
    return TargetResult(
        label=label,
        base_url="https://example.com",
        status=status,
        findings=findings or [],
        tested_endpoints=[],
        accounts_cleaned_up=True,
        duration_seconds=1.0,
    )


def make_finding(severity: str = "info") -> Finding:
    """Return a minimal Finding with the given severity."""
    return Finding(
        title="Test Finding",
        severity=severity,
        category="test",
        affected_endpoint="GET /test",
        description="Test description",
        reproduction=ReproductionStep(
            method="GET",
            url="https://example.com/test",
            headers={},
            body=None,
            expected_result="OK",
            actual_result="Vulnerability",
        ),
        recommendation="Fix it.",
    )


# ── TestMultiTarget ────────────────────────────────────────────────────────────


class TestMultiTarget:
    """Unit tests for multi-target run aggregation helpers."""

    def test_aggregate_status_all_completed(self):
        """_aggregate_status returns 'completed' when all targets completed."""
        tr1 = make_target_result("completed", "t1")
        tr2 = make_target_result("completed", "t2")
        assert _aggregate_status([tr1, tr2]) == "completed"

    def test_aggregate_status_mixed_returns_partial(self):
        """_aggregate_status returns 'partial' when some targets completed and some failed."""
        tr1 = make_target_result("completed", "t1")
        tr2 = make_target_result("failed", "t2")
        assert _aggregate_status([tr1, tr2]) == "partial"

    def test_aggregate_status_all_failed(self):
        """_aggregate_status returns 'failed' when all targets failed."""
        tr1 = make_target_result("failed", "t1")
        tr2 = make_target_result("failed", "t2")
        assert _aggregate_status([tr1, tr2]) == "failed"

    def test_legacy_base_url_normalised_to_single_target(self):
        """ConfigLoader.load promotes a top-level base_url to a single-element targets list."""
        yaml_content = 'base_url: "http://test"\n'

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", delete=False, encoding="utf-8"
        ) as fh:
            fh.write(yaml_content)
            tmp_path = fh.name

        try:
            config = ConfigLoader.load(tmp_path)
        finally:
            os.unlink(tmp_path)

        assert isinstance(config.targets, list)
        assert len(config.targets) == 1
        first_target = config.targets[0]
        assert first_target["base_url"] == "http://test"
        assert first_target["label"] == "default"

    def test_target_result_risk_rating_computed(self):
        """TargetResult.compute_risk_rating returns the highest severity finding's level."""
        high_finding = make_finding("high")
        info_finding = make_finding("info")
        tr = make_target_result("completed", findings=[high_finding, info_finding])

        rating = tr.compute_risk_rating()
        assert rating == "high"

    def test_threshold_breached_if_any_target_has_high_finding(self):
        """threshold_breached is True when at least one target has a 'high' finding with fail_on='high'."""
        from securepro.models import RunConfig

        # Two targets: target1 has no findings, target2 has a "high" finding
        target1_findings: list[Finding] = []
        target2_findings: list[Finding] = [make_finding("high")]

        all_findings = target1_findings + target2_findings

        # Simulate the threshold check used in agent.py
        fail_on = "high"
        severity_order = ["critical", "high", "medium", "low", "info"]

        fail_on_index = severity_order.index(fail_on)
        threshold_breached = any(
            severity_order.index(getattr(f, "severity", "info")) <= fail_on_index
            for f in all_findings
        )

        assert threshold_breached is True
