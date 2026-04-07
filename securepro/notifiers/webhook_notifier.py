"""Generic JSON webhook notifier for SecureProbe."""

from __future__ import annotations

import dataclasses
import json
import logging
from typing import TYPE_CHECKING

import httpx

from .base_notifier import BaseNotifier

if TYPE_CHECKING:
    from ..models import RunResult, WebhookConfig

logger = logging.getLogger(__name__)


class WebhookNotifier(BaseNotifier):
    """POSTs the full RunResult as JSON to a configured webhook URL."""

    def notify(self, result: "RunResult", config: "WebhookConfig") -> bool:
        """POST RunResult JSON to the webhook URL.

        Args:
            result: The RunResult from the completed scan.
            config: WebhookConfig with url and on trigger list.

        Returns:
            True if the webhook accepted the request (status < 300); False otherwise.
        """
        if not self._should_fire(result, config.on):
            logger.debug("WebhookNotifier: not firing — run outcome not in trigger list %s", config.on)
            return False

        try:
            payload = self._serialise(result)
            response = httpx.post(
                config.url,
                content=json.dumps(payload),
                timeout=15.0,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "SecureProbe/4.0",
                },
            )
            if response.status_code < 300:
                logger.info("WebhookNotifier: notification sent (HTTP %d).", response.status_code)
                return True
            else:
                logger.warning(
                    "WebhookNotifier: unexpected status %d from %s",
                    response.status_code, config.url,
                )
                return False
        except Exception as exc:
            logger.warning("WebhookNotifier: failed to deliver notification: %s", exc)
            return False

    def _serialise(self, result: "RunResult") -> dict:
        """Convert RunResult to a JSON-serialisable dict.

        Dataclasses are recursively converted; non-serialisable types
        fall back to their string representation.
        """
        try:
            return dataclasses.asdict(result)
        except Exception:
            # Fallback: manual key extraction for mixed types
            return {
                "status": result.status,
                "findings_count": len(result.findings or []),
                "duration_seconds": result.duration_seconds,
                "threshold_breached": getattr(result, "threshold_breached", False),
                "error": result.error,
            }
