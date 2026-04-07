"""ReportWriter — uses an LLM provider to generate a structured security report.

Takes the list of Finding objects produced during a run, builds structured
prompts, and calls the LLM provider to produce narrative sections: executive
summary, per-finding analysis, methodology description, and appendices.
Assembles all sections into a ReportContent object ready for export.
"""

from __future__ import annotations

import logging
from datetime import date

from ..models import Finding, RunConfig, ReportContent
from .base_provider import BaseProvider

logger = logging.getLogger(__name__)


class ReportWriter:
    """Transforms raw findings into a full :class:`~securepro.models.ReportContent`
    via an LLM provider.

    Args:
        provider: A concrete :class:`BaseProvider` implementation used for LLM
            calls.
        config: The run configuration, used to extract metadata such as the
            target URL.
    """

    def __init__(self, provider: BaseProvider, config: RunConfig) -> None:
        self.provider = provider
        self.config = config

    def write(self, findings: list[Finding]) -> ReportContent:
        """Generate and assemble all report sections from *findings*.

        Delegates to :meth:`BaseProvider.synthesise_report`, then enriches
        the ``cover`` dict with runtime metadata.  If the provider returns an
        empty ``executive_summary`` a basic one is generated from finding
        severity counts.

        Args:
            findings: All :class:`~securepro.models.Finding` objects collected
                during the test run.

        Returns:
            An enriched :class:`~securepro.models.ReportContent` ready for
            export.
        """
        # Build the list of tested endpoint strings from the config routes.
        tested_endpoints: list[str] = [
            f"{r.method.upper()} {r.path}" for r in self.config.routes
        ]

        # Ask the provider to synthesise the report.
        try:
            report: ReportContent = self.provider.synthesise_report(
                findings, tested_endpoints
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ReportWriter.write: provider.synthesise_report raised unexpectedly "
                "(%s: %s) — generating basic fallback report. [LLM_FALLBACK]",
                type(exc).__name__,
                exc,
            )
            report = ReportContent(
                cover={},
                executive_summary=self._basic_executive_summary(findings),
                findings_narrative=[
                    {
                        "title": f.title,
                        "severity": f.severity,
                        "description": f.description,
                        "recommendation": f.recommendation,
                        "affected_endpoint": f.affected_endpoint,
                    }
                    for f in findings
                ],
                tested_surface=[{"endpoint": ep} for ep in tested_endpoints],
                methodology=(
                    "SecureProbe performs automated black-box and grey-box security "
                    "testing across misconfiguration, authentication, and data-exposure "
                    "categories."
                ),
                appendix=[],
            )

        # Enrich the cover section with runtime metadata.
        cover = dict(report.cover)  # shallow copy to avoid mutating original
        cover["target_url"] = self.config.base_url
        cover["date"] = date.today().isoformat()
        cover["overall_risk"] = self._compute_overall_risk(findings)

        # Ensure executive summary is present; generate a fallback if not.
        executive_summary = report.executive_summary
        if not executive_summary:
            executive_summary = self._basic_executive_summary(findings)

        return ReportContent(
            cover=cover,
            executive_summary=executive_summary,
            findings_narrative=report.findings_narrative,
            tested_surface=report.tested_surface,
            methodology=report.methodology,
            appendix=report.appendix,
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_overall_risk(findings: list[Finding]) -> str:
        """Return the highest severity present across all findings, or 'none' if empty."""
        for sev in ("critical", "high", "medium", "low", "info"):
            if any(f.severity.lower() == sev for f in findings):
                return sev
        return "none"

    @staticmethod
    def _basic_executive_summary(findings: list[Finding]) -> str:
        """Generate a minimal executive summary from severity counts.

        Args:
            findings: The findings to summarise.

        Returns:
            A plain-text executive summary string.
        """
        if not findings:
            return (
                "SecureProbe completed the assessment with no findings identified."
            )

        severity_counts: dict[str, int] = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        severity_order = ["critical", "high", "medium", "low", "info"]
        parts = [
            f"{severity_counts[sev]} {sev}"
            for sev in severity_order
            if sev in severity_counts
        ]
        breakdown = ", ".join(parts)
        total = len(findings)

        return (
            f"SecureProbe identified {total} finding(s) during this assessment. "
            f"Severity breakdown: {breakdown}. "
            "Please review the findings narrative for detailed descriptions "
            "and recommended remediation steps."
        )
