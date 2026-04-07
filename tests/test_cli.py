"""Tests for the SecureProbe CLI entry point.

Covers:
- Exit code 0 on a clean completed run with no threshold breach
- Exit code 1 when the threshold_breached flag is set on the RunResult
- Exit code 2 when agent.run raises an unhandled exception
- Exit code 2 when the --config path does not exist (click Path(exists=True))
"""

from __future__ import annotations

import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest
import yaml
from click.testing import CliRunner

from securepro.cli import main
from securepro.models import RunResult


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_run_result(
    status: str = "completed",
    findings: list | None = None,
    threshold_breached: bool = False,
) -> RunResult:
    """Return a minimal RunResult suitable for mocking agent.run."""
    return RunResult(
        status=status,  # type: ignore[arg-type]
        findings=findings or [],
        report_paths={},
        tested_endpoints=[],
        accounts_cleaned_up=True,
        duration_seconds=0.1,
        threshold_breached=threshold_breached,
    )


def write_temp_config(base_url: str = "https://example.com") -> str:
    """Write a minimal securepro YAML config to a temp file and return its path."""
    config_data = {"base_url": base_url}
    tmp = tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".yml",
        delete=False,
        encoding="utf-8",
    )
    yaml.dump(config_data, tmp)
    tmp.close()
    return tmp.name


# ── Test class ─────────────────────────────────────────────────────────────────


class TestCli:
    """Unit tests for the SecureProbe CLI using CliRunner."""

    def test_cli_exits_0_on_clean_run(self):
        """When agent.run returns a completed RunResult with no findings and
        threshold_breached=False, the CLI exits with code 0."""
        runner = CliRunner()
        config_path = write_temp_config()

        try:
            mock_result = make_run_result(
                status="completed",
                findings=[],
                threshold_breached=False,
            )

            with patch("securepro.agent.run", return_value=mock_result):
                result = runner.invoke(main, ["--config", config_path])

            assert result.exit_code == 0, (
                f"Expected exit code 0, got {result.exit_code}.\n"
                f"Output: {result.output}"
            )
        finally:
            os.unlink(config_path)

    def test_cli_exits_1_on_threshold_breach(self):
        """When agent.run returns a completed RunResult containing a high-severity
        finding and the config has fail_on='high', the CLI exits with code 1."""
        runner = CliRunner()

        # Write a config with fail_on set so the threshold logic in the CLI fires.
        config_data = {"base_url": "https://example.com", "fail_on": "high"}
        import tempfile as _tmp
        tmp = _tmp.NamedTemporaryFile(
            mode="w", suffix=".yml", delete=False, encoding="utf-8"
        )
        yaml.dump(config_data, tmp)
        tmp.close()
        config_path = tmp.name

        try:
            from securepro.models import Finding, ReproductionStep
            high_finding = Finding(
                title="SQL Injection",
                severity="high",
                category="injection",
                affected_endpoint="POST /api/login",
                description="SQL injection found.",
                reproduction=ReproductionStep(
                    method="POST",
                    url="https://example.com/api/login",
                    headers={},
                    body=None,
                    expected_result="400",
                    actual_result="500",
                ),
                recommendation="Use parameterised queries.",
            )
            mock_result = make_run_result(
                status="completed",
                findings=[high_finding],
                threshold_breached=True,
            )

            with patch("securepro.agent.run", return_value=mock_result):
                result = runner.invoke(main, ["--config", config_path])

            assert result.exit_code == 1, (
                f"Expected exit code 1, got {result.exit_code}.\n"
                f"Output: {result.output}"
            )
        finally:
            os.unlink(config_path)

    def test_cli_exits_2_on_agent_error(self):
        """When agent.run raises an unhandled exception, the CLI catches it and
        exits with code 2."""
        runner = CliRunner()
        config_path = write_temp_config()

        try:
            with patch("securepro.agent.run", side_effect=RuntimeError("boom")):
                result = runner.invoke(main, ["--config", config_path])

            assert result.exit_code == 2, (
                f"Expected exit code 2, got {result.exit_code}.\n"
                f"Output: {result.output}"
            )
        finally:
            os.unlink(config_path)

    def test_cli_exits_2_on_missing_config(self):
        """When --config points to a non-existent file, click's Path(exists=True)
        validation rejects it and the CLI exits with code 2."""
        runner = CliRunner()
        result = runner.invoke(main, ["--config", "nonexistent_file.yml"])

        assert result.exit_code == 2, (
            f"Expected exit code 2, got {result.exit_code}.\n"
            f"Output: {result.output}"
        )
