"""BaseProvider — abstract interface for LLM backends used by SecureProbe.

All LLM provider implementations (Claude, OpenAI, local models, etc.) must
implement this interface so the rest of the system remains provider-agnostic.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import Endpoint, Finding, ReportContent


class BaseProvider(ABC):
    """Abstract base class for LLM provider integrations.

    Concrete providers must implement :meth:`generate_payloads` to produce
    test payloads for a given endpoint and test type, and
    :meth:`synthesise_report` to turn raw findings into a structured report.
    """

    @abstractmethod
    def generate_payloads(self, endpoint: Endpoint, test_type: str) -> list[str]:
        """Generate contextually relevant test payloads for the given endpoint.

        Args:
            endpoint: The endpoint being tested.
            test_type: One of ``"misconfig"``, ``"auth"``, or
                ``"data_exposure"``.

        Returns:
            A list of payload strings appropriate for the test type and
            endpoint context.
        """
        ...

    @abstractmethod
    def generate_injection_payloads(self, endpoint: Endpoint) -> dict:
        """Generate SQL, XSS, and command-injection payloads in a single call.

        Consolidates the three separate :meth:`generate_payloads` calls
        (``"sql"``, ``"xss_reflected"``, ``"command"``) made by
        :class:`~securepro.testers.injection_tester.InjectionTester` into one
        LLM request, reducing API usage by 66% per endpoint.

        Args:
            endpoint: The endpoint being tested.

        Returns:
            A dict with keys ``"sql"``, ``"xss_reflected"``, and ``"command"``,
            each mapping to a list of payload strings.
        """
        ...

    @abstractmethod
    def synthesise_report(
        self,
        findings: list[Finding],
        tested_endpoints: list[str],
    ) -> ReportContent:
        """Synthesise a structured report from raw findings.

        Args:
            findings: All :class:`~securepro.models.Finding` objects collected
                during the test run.
            tested_endpoints: String representations of every endpoint that
                was exercised (e.g. ``"GET /api/users"``).

        Returns:
            A :class:`~securepro.models.ReportContent` with all six sections
            populated.
        """
        ...
