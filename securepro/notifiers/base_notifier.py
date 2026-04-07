"""Base class for all SecureProbe notifiers."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import RunResult

logger = logging.getLogger(__name__)


class BaseNotifier(ABC):
    """Abstract base for run-completion notifiers."""

    @abstractmethod
    def notify(self, result: "RunResult", config: object) -> bool:
        """Send a notification. Return True on success, False on failure."""
        ...

    def _should_fire(self, result: "RunResult", on_list: list[str]) -> bool:
        """Return True if the run outcome matches one of the trigger events in on_list.

        Supported trigger values:
          - "completed"          — run finished (status == "completed" or "partial")
          - "threshold_breached" — result.threshold_breached is True
          - "failed"             — run status == "failed"

        Args:
            result:  The RunResult from a completed scan.
            on_list: List of trigger event strings from config.

        Returns:
            True if the notifier should fire; False otherwise.
        """
        for trigger in on_list:
            if trigger == "completed" and result.status in ("completed", "partial"):
                return True
            if trigger == "threshold_breached" and getattr(result, "threshold_breached", False):
                return True
            if trigger == "failed" and result.status == "failed":
                return True
        return False
