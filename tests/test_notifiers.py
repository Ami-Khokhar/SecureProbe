"""Tests for SlackNotifier and WebhookNotifier."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import (
    Finding,
    ReproductionStep,
    RunResult,
    SlackConfig,
    WebhookConfig,
)
from securepro.notifiers.slack_notifier import SlackNotifier
from securepro.notifiers.webhook_notifier import WebhookNotifier


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_run_result(
    status: str = "completed",
    threshold_breached: bool = False,
    findings: list | None = None,
) -> RunResult:
    """Build a minimal RunResult for notifier tests."""
    return RunResult(
        status=status,
        findings=findings or [],
        report_paths={},
        tested_endpoints=[],
        accounts_cleaned_up=True,
        duration_seconds=1.5,
        threshold_breached=threshold_breached,
    )


def make_http_response(status_code: int = 200) -> MagicMock:
    """Return a MagicMock resembling an httpx.Response."""
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.text = "ok"
    return resp


# ── TestNotifiers ──────────────────────────────────────────────────────────────


class TestNotifiers:
    """Unit tests for SlackNotifier and WebhookNotifier."""

    def test_slack_sends_to_webhook_on_threshold_breach(self):
        """SlackNotifier.notify returns True and calls httpx.post when threshold_breached."""
        result = make_run_result(status="completed", threshold_breached=True)
        config = SlackConfig(
            webhook_url="https://hooks.slack.com/x",
            on=["threshold_breached"],
        )

        with patch("httpx.post", return_value=make_http_response(200)) as mock_post:
            outcome = SlackNotifier().notify(result, config)

        assert outcome is True
        mock_post.assert_called_once()
        # Verify it posted to the correct URL
        call_args = mock_post.call_args
        assert call_args[0][0] == "https://hooks.slack.com/x"

    def test_slack_does_not_fire_when_outcome_not_in_on_list(self):
        """SlackNotifier.notify returns False and does NOT call httpx.post when event not in on."""
        result = make_run_result(status="completed", threshold_breached=False)
        config = SlackConfig(
            webhook_url="https://hooks.slack.com/x",
            on=["failed"],
        )

        with patch("httpx.post", return_value=make_http_response(200)) as mock_post:
            outcome = SlackNotifier().notify(result, config)

        assert outcome is False
        mock_post.assert_not_called()

    def test_webhook_sends_full_result_json(self):
        """WebhookNotifier.notify returns True and posts to the correct URL with JSON header."""
        result = make_run_result(status="completed", threshold_breached=True)
        config = WebhookConfig(
            url="https://your-server.com/securepro-results",
            on=["threshold_breached"],
        )

        with patch("httpx.post", return_value=make_http_response(200)) as mock_post:
            outcome = WebhookNotifier().notify(result, config)

        assert outcome is True
        mock_post.assert_called_once()

        call_kwargs = mock_post.call_args
        # URL should be the webhook URL
        assert call_kwargs[0][0] == "https://your-server.com/securepro-results"
        # Content-Type header must be application/json
        headers = call_kwargs[1].get("headers", {})
        assert headers.get("Content-Type") == "application/json"

    def test_slack_returns_false_on_connection_failure(self):
        """SlackNotifier.notify returns False (no exception) when httpx.post raises ConnectError."""
        result = make_run_result(status="completed", threshold_breached=True)
        config = SlackConfig(
            webhook_url="https://hooks.slack.com/x",
            on=["threshold_breached"],
        )

        with patch("httpx.post", side_effect=httpx.ConnectError("refused")):
            outcome = SlackNotifier().notify(result, config)

        assert outcome is False

    def test_webhook_returns_false_on_connection_failure(self):
        """WebhookNotifier.notify returns False (no exception) when httpx.post raises ConnectError."""
        result = make_run_result(status="completed", threshold_breached=True)
        config = WebhookConfig(
            url="https://your-server.com/securepro-results",
            on=["threshold_breached"],
        )

        with patch("httpx.post", side_effect=httpx.ConnectError("refused")):
            outcome = WebhookNotifier().notify(result, config)

        assert outcome is False
