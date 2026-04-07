"""MarkdownExporter — renders a ReportContent to a Markdown (.md) file.

Produces a well-structured Markdown document with:
- Cover block (target, date, tester info)
- Executive summary section
- Per-finding sections with severity badges, reproduction steps, and recommendations
- Tested surface table
- Methodology section
- Appendix
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import List

from ..models import Finding, ReportContent

# Severity ordering for sorting findings (lower index = higher priority)
_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


class MarkdownExporter:
    """Exports a ReportContent object (plus raw findings) to a Markdown file.

    The output filename is auto-generated as ``securepro_report_<YYYYMMDD_HHMMSS>.md``
    inside *output_path*.
    """

    def __init__(self, output_path: str = ".") -> None:
        """Initialise the exporter.

        Args:
            output_path: Directory where the report file will be written.
                         Created automatically if it does not exist.
        """
        self.output_path = Path(output_path)

    # ── Public API ────────────────────────────────────────────────────────────

    def export(
        self,
        report: ReportContent,
        findings: List[Finding],
        target_url: str,
        target_results=None,
        tester_coverage: list | None = None,
    ) -> str:
        """Write the report to a ``.md`` file and return the absolute file path.

        Args:
            report:         Structured content sections from the LLM report writer.
            findings:       Raw Finding objects produced by the tester modules.
            target_url:     The base URL that was tested (used in the cover section).
            target_results: Optional list of TargetResult objects for multi-target
                            runs.  When provided and more than one target is present,
                            a Per-Target Summary table is inserted after the cover
                            section.  Single-target call sites may omit this argument.

        Returns:
            Absolute path of the written Markdown file as a string.
        """
        self.output_path.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"securepro_report_{timestamp}.md"
        file_path = self.output_path / filename

        content = self._render(report, findings, target_url, target_results, tester_coverage)
        file_path.write_text(content, encoding="utf-8")

        return str(file_path.resolve())

    # ── Rendering helpers ─────────────────────────────────────────────────────

    def _render(
        self,
        report: ReportContent,
        findings: List[Finding],
        target_url: str,
        target_results=None,
        tester_coverage: list | None = None,
    ) -> str:
        """Build and return the full Markdown string.

        Args:
            report:         Structured content sections.
            findings:       Raw Finding objects.
            target_url:     Base URL under test.
            target_results: Optional list of TargetResult objects; when provided
                            and contains more than one entry a Per-Target Summary
                            table is inserted after the cover section.

        Returns:
            Complete Markdown document as a single string.
        """
        sorted_findings = sorted(
            findings,
            key=lambda f: _SEVERITY_ORDER.get(f.severity.lower(), 99),
        )

        sections: list[str] = [
            self._render_title(),
            self._render_cover(report, target_url),
        ]

        if target_results is not None and len(target_results) > 1:
            sections.append(self._render_per_target_summary(target_results))

        sections += [
            self._render_executive_summary(report, sorted_findings),
            self._render_findings(sorted_findings),
            self._render_tested_surface(report),
        ]

        if tester_coverage:
            sections.append(self._render_tester_coverage(tester_coverage))

        sections += [
            self._render_methodology(report),
            self._render_appendix(sorted_findings),
        ]
        return "\n".join(sections)

    # ── Section renderers ─────────────────────────────────────────────────────

    @staticmethod
    def _render_title() -> str:
        return "# SecureProbe Security Report\n"

    @staticmethod
    def _render_cover(report: ReportContent, target_url: str) -> str:
        """Render the cover metadata block."""
        cover = report.cover
        date_str = cover.get("date", datetime.now().strftime("%Y-%m-%d"))
        risk_rating = cover.get("overall_risk", cover.get("risk_rating", "Unknown"))

        lines = [
            "## Cover",
            "",
            f"- **Target:** {target_url}",
            f"- **Date:** {date_str}",
            f"- **Overall Risk:** {risk_rating}",
            "- **Generated by:** SecureProbe v0.1.0",
            "",
            "---",
            "",
        ]
        return "\n".join(lines)

    @staticmethod
    def _render_per_target_summary(target_results) -> str:
        """Render a Per-Target Summary table for multi-target runs.

        Args:
            target_results: List of TargetResult objects.

        Returns:
            Markdown string containing a summary table section.
        """
        lines = [
            "## Per-Target Summary",
            "",
            "| Target | URL | Risk | Findings | Duration |",
            "|--------|-----|------|----------|----------|",
        ]
        for tr in target_results:
            label = getattr(tr, "label", "default")
            base_url = getattr(tr, "base_url", "")
            risk = getattr(tr, "risk_rating", "info")
            finding_count = len(getattr(tr, "findings", []))
            duration = getattr(tr, "duration_seconds", 0.0)
            lines.append(
                f"| {label} | {base_url} | {risk.upper()} | {finding_count} | {duration:.1f}s |"
            )
        lines += ["", "---", ""]
        return "\n".join(lines)

    @staticmethod
    def _render_executive_summary(
        report: ReportContent,
        sorted_findings: List[Finding],
    ) -> str:
        """Render the executive summary and findings-by-severity table."""
        severity_counts: dict[str, int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0,
        }
        for f in sorted_findings:
            key = f.severity.capitalize()
            if key in severity_counts:
                severity_counts[key] += 1

        table_rows = "\n".join(
            f"| {sev} | {count} |"
            for sev, count in severity_counts.items()
        )

        lines = [
            "## Executive Summary",
            "",
            report.executive_summary,
            "",
            "### Findings by Severity",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            table_rows,
            "",
            "---",
            "",
        ]
        return "\n".join(lines)

    @staticmethod
    def _render_findings(sorted_findings: List[Finding]) -> str:
        """Render each finding as a subsection, ordered Critical → Info."""
        if not sorted_findings:
            lines = [
                "## Findings",
                "",
                "_No findings recorded._",
                "",
                "---",
                "",
            ]
            return "\n".join(lines)

        parts: list[str] = ["## Findings", ""]

        for finding in sorted_findings:
            rep = finding.reproduction
            headers_json = json.dumps(rep.headers, indent=2) if rep.headers else "{}"
            body_json = json.dumps(rep.body, indent=2) if rep.body else "null"

            block = [
                f"### [{finding.severity.upper()}] {finding.title}",
                "",
                f"- **ID:** {finding.id}",
                f"- **Category:** {finding.category}",
                f"- **Affected Endpoint:** {finding.affected_endpoint}",
                f"- **Severity:** {finding.severity}",
                "",
                "#### Description",
                "",
                finding.description,
                "",
                "#### Reproduction Steps",
                "",
                f"- **Method:** {rep.method}",
                f"- **URL:** {rep.url}",
                f"- **Headers:** `{headers_json}`",
                f"- **Body:** `{body_json}`",
                f"- **Expected:** {rep.expected_result}",
                f"- **Actual:** {rep.actual_result}",
                "",
                "#### Recommendation",
                "",
                finding.recommendation,
                "",
                "---",
                "",
            ]
            parts.extend(block)

        return "\n".join(parts)

    @staticmethod
    def _render_tested_surface(report: ReportContent) -> str:
        """Render the tested surface as a Markdown table."""
        lines = [
            "## Tested Surface",
            "",
            "| Endpoint | Method | Auth Required | Checks Run |",
            "|----------|--------|---------------|------------|",
        ]

        for entry in report.tested_surface:
            endpoint = entry.get("endpoint", entry.get("path", ""))
            method = entry.get("method", "")
            auth = "Yes" if entry.get("auth_required", False) else "No"
            checks = entry.get("checks_run", entry.get("checks", ""))
            lines.append(f"| {endpoint} | {method} | {auth} | {checks} |")

        lines += ["", "---", ""]
        return "\n".join(lines)

    @staticmethod
    def _render_tester_coverage(coverage: list) -> str:
        """Render a Tester Coverage table showing which testers ran, were skipped, or errored."""
        lines = [
            "## Tester Coverage",
            "",
            "| Tester | Status | Findings | Notes |",
            "|--------|--------|----------|-------|",
        ]
        for entry in coverage:
            tester = entry.get("tester", "")
            status = entry.get("status", "")
            findings = str(entry.get("findings", "—")) if "findings" in entry else "—"
            reason = entry.get("reason", "")
            status_icon = {"ran": "✓ ran", "skipped": "⚠ skipped", "error": "✗ error"}.get(status, status)
            lines.append(f"| {tester} | {status_icon} | {findings} | {reason} |")
        lines += ["", "---", ""]
        return "\n".join(lines)

    @staticmethod
    def _render_methodology(report: ReportContent) -> str:
        """Render the methodology narrative section."""
        lines = [
            "## Methodology",
            "",
            report.methodology,
            "",
            "---",
            "",
        ]
        return "\n".join(lines)

    @staticmethod
    def _render_appendix(sorted_findings: List[Finding]) -> str:
        """Render the appendix with full reproduction details for every finding."""
        lines = [
            "## Appendix — Raw Reproduction Steps",
            "",
        ]

        if not sorted_findings:
            lines.append("_No findings to list._\n")
            return "\n".join(lines)

        for finding in sorted_findings:
            rep = finding.reproduction
            headers_json = json.dumps(rep.headers, indent=2) if rep.headers else "{}"
            body_json = json.dumps(rep.body, indent=2) if rep.body else "null"

            block = [
                f"### {finding.title}",
                "",
                f"**ID:** {finding.id}  ",
                f"**Severity:** {finding.severity}  ",
                f"**Category:** {finding.category}",
                "",
                "```",
                f"Method:   {rep.method}",
                f"URL:      {rep.url}",
                f"Headers:  {headers_json}",
                f"Body:     {body_json}",
                f"Expected: {rep.expected_result}",
                f"Actual:   {rep.actual_result}",
                "```",
                "",
            ]
            lines.extend(block)

        return "\n".join(lines)
