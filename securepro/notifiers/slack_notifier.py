"""Slack Incoming Webhook notifier for SecureProbe."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

import httpx

from .base_notifier import BaseNotifier

if TYPE_CHECKING:
    from ..models import RunResult, SlackConfig

logger = logging.getLogger(__name__)


class SlackNotifier(BaseNotifier):
    """Sends a Slack notification via an Incoming Webhook URL."""

    def notify(self, result: "RunResult", config: "SlackConfig") -> bool:
        """POST a formatted message to the Slack Incoming Webhook.

        Args:
            result: The RunResult from the completed scan.
            config: SlackConfig with webhook_url and on trigger list.

        Returns:
            True if Slack accepted the message (HTTP 200); False otherwise.
        """
        if not self._should_fire(result, config.on):
            logger.debug("SlackNotifier: not firing — run outcome not in trigger list %s", config.on)
            return False

        try:
            payload = self._build_blocks(result)
            response = httpx.post(
                config.webhook_url,
                json=payload,
                timeout=10.0,
                headers={"Content-Type": "application/json"},
            )
            if response.status_code == 200:
                logger.info("SlackNotifier: notification sent successfully.")
                return True
            else:
                logger.warning(
                    "SlackNotifier: webhook returned non-200 status %d: %s",
                    response.status_code, response.text[:200],
                )
                return False
        except Exception as exc:
            logger.warning("SlackNotifier: failed to send notification: %s", exc)
            return False

    def _format_message(self, result: "RunResult") -> str:
        """Build a plain-text summary string for the notification.

        Includes: overall status, risk rating, finding counts by severity, duration.
        """
        findings = result.findings or []
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = getattr(f, "severity", "info").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

        targets = getattr(result, "targets", [])
        target_summary = ""
        if targets:
            labels = [getattr(t, "label", t.get("label", "?")) if isinstance(t, dict) else getattr(t, "label", "?") for t in targets]
            target_summary = f"\n*Targets:* {', '.join(labels)}"

        threshold_note = " ⚠️ *Threshold breached*" if getattr(result, "threshold_breached", False) else ""

        return (
            f"*SecureProbe Scan Complete*{threshold_note}\n"
            f"*Status:* {result.status}{target_summary}\n"
            f"*Duration:* {result.duration_seconds:.1f}s\n"
            f"*Findings:* Critical: {severity_counts['critical']} | "
            f"High: {severity_counts['high']} | "
            f"Medium: {severity_counts['medium']} | "
            f"Low: {severity_counts['low']} | "
            f"Info: {severity_counts['info']}"
        )

    def _build_blocks(self, result: "RunResult") -> dict:
        """Build a Slack Block Kit payload.

        For multi-target runs, includes a per-target severity breakdown section.
        """
        text = self._format_message(result)
        blocks: list[dict] = [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": text},
            }
        ]

        # Per-target breakdown for multi-target runs
        targets = getattr(result, "targets", [])
        if len(targets) > 1:
            blocks.append({"type": "divider"})
            for target in targets:
                label = getattr(target, "label", "unknown") if not isinstance(target, dict) else target.get("label", "unknown")
                base_url = getattr(target, "base_url", "") if not isinstance(target, dict) else target.get("base_url", "")
                risk = getattr(target, "risk_rating", "info") if not isinstance(target, dict) else target.get("risk_rating", "info")
                t_findings = getattr(target, "findings", []) if not isinstance(target, dict) else target.get("findings", [])
                blocks.append({
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*{label}* (`{base_url}`)\nRisk: *{risk.upper()}* | Findings: {len(t_findings)}",
                    },
                })

        return {"blocks": blocks, "text": text}  # text is fallback for notifications
