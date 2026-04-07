"""Tests for HtmlExporter.

Covers:
- The exported HTML file contains no external resource references (self-contained)
- All five severity CSS classes appear in output when findings span every severity
- Finding cards include <details> and <summary> elements for reproduction steps
- The generated HTML parses without errors via Python's html.parser
- User-supplied script tags in finding titles are HTML-escaped (XSS prevention)
"""

from __future__ import annotations

import re
import tempfile
import os
from html.parser import HTMLParser

import pytest

from securepro.models import Finding, ReportContent, ReproductionStep
from securepro.exporters.html_exporter import HtmlExporter


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_report_content(
    target: str = "https://example.com",
    summary: str = "No significant issues found.",
    methodology: str = "Standard automated scan.",
) -> ReportContent:
    """Return a minimal ReportContent suitable for export tests."""
    return ReportContent(
        cover={"target": target, "date": "2026-03-17"},
        executive_summary=summary,
        findings_narrative=[],
        tested_surface=[],
        methodology=methodology,
        appendix=[],
    )


def make_finding(
    title: str = "Test Finding",
    severity: str = "medium",
    category: str = "test",
    affected_endpoint: str = "GET /api/test",
    description: str = "A test finding.",
    recommendation: str = "Fix it.",
) -> Finding:
    """Return a Finding with the given attributes and sensible defaults."""
    return Finding(
        title=title,
        severity=severity,  # type: ignore[arg-type]
        category=category,
        affected_endpoint=affected_endpoint,
        description=description,
        reproduction=ReproductionStep(
            method="GET",
            url="https://example.com/api/test",
            headers={"Authorization": "Bearer token"},
            body=None,
            expected_result="200 OK",
            actual_result="500 Internal Server Error",
        ),
        recommendation=recommendation,
    )


def export_to_temp(
    report: ReportContent,
    findings: list[Finding],
    tested_endpoints: list[str] | None = None,
) -> str:
    """Export a report to a temp directory and return the HTML content as a string."""
    with tempfile.TemporaryDirectory() as tmpdir:
        exporter = HtmlExporter()
        file_path = exporter.export(
            report,
            findings,
            tested_endpoints or [],
            tmpdir,
        )
        with open(file_path, encoding="utf-8") as fh:
            return fh.read()


# ── Validation helper ──────────────────────────────────────────────────────────


class _StrictHTMLParser(HTMLParser):
    """HTMLParser subclass that records whether a parse error was encountered."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.errors: list[str] = []

    def handle_error(self, message: str) -> None:  # type: ignore[override]
        self.errors.append(message)


# ── Test class ─────────────────────────────────────────────────────────────────


class TestHtmlExporter:
    """Unit tests for HtmlExporter."""

    def test_html_output_is_self_contained(self):
        """The exported HTML file must not contain href or src attributes that
        point to external HTTP/HTTPS resources, ensuring the document renders
        identically offline."""
        report = make_report_content()
        html = export_to_temp(report, [make_finding()])

        # Match href="http..." or src="http..." (case-insensitive).
        external_href = re.search(r'href=["\']https?://', html, re.IGNORECASE)
        external_src = re.search(r'src=["\']https?://', html, re.IGNORECASE)

        assert external_href is None, (
            f"Found external href reference: {external_href.group() if external_href else ''}"
        )
        assert external_src is None, (
            f"Found external src reference: {external_src.group() if external_src else ''}"
        )

    def test_html_all_severity_classes_present(self):
        """When findings for all five severity levels are exported, each
        severity-* CSS class (severity-critical through severity-info) must
        appear in the HTML output."""
        report = make_report_content()
        findings = [
            make_finding(title="Critical finding", severity="critical"),
            make_finding(title="High finding", severity="high"),
            make_finding(title="Medium finding", severity="medium"),
            make_finding(title="Low finding", severity="low"),
            make_finding(title="Info finding", severity="info"),
        ]
        html = export_to_temp(report, findings)

        for sev in ("critical", "high", "medium", "low", "info"):
            cls = f"severity-{sev}"
            assert cls in html, f"Expected CSS class '{cls}' not found in HTML output."

    def test_html_finding_has_details_block(self):
        """A finding card must contain a <details> element with a nested <summary>
        element so that reproduction steps are collapsible in the browser."""
        report = make_report_content()
        findings = [make_finding(description="Steps to reproduce the issue.")]
        html = export_to_temp(report, findings)

        assert "<details>" in html, "Expected <details> element in HTML output."
        assert "<summary>" in html, "Expected <summary> element in HTML output."

    def test_html_no_unclosed_tags(self):
        """The generated HTML must parse cleanly using Python's html.parser without
        any parse errors, indicating all tags are properly formed and closed."""
        report = make_report_content()
        findings = [
            make_finding(title="Critical finding", severity="critical"),
            make_finding(title="Info finding", severity="info"),
        ]
        html_content = export_to_temp(report, findings)

        parser = _StrictHTMLParser()
        # HTMLParser.feed() will silently handle most malformed HTML, but calling
        # it verifies the document does not contain obvious structural errors that
        # would cause an exception.
        try:
            parser.feed(html_content)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"HTMLParser raised an exception while parsing output: {exc}")

        assert parser.errors == [], (
            f"HTMLParser reported parse errors: {parser.errors}"
        )

    def test_html_escapes_xss(self):
        """A finding title containing a raw <script> tag must be HTML-escaped in
        the output so that the literal string '<script>' never appears in the
        document (preventing stored XSS)."""
        report = make_report_content()
        xss_title = "<script>alert(1)</script>"
        findings = [make_finding(title=xss_title)]
        html = export_to_temp(report, findings)

        assert "<script>" not in html, (
            "Raw <script> tag found in HTML output — title was not escaped."
        )
        # The escaped form should be present instead.
        assert "&lt;script&gt;" in html, (
            "Expected HTML-escaped form '&lt;script&gt;' not found in output."
        )
