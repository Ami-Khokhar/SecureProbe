"""PdfExporter — renders a ReportContent to a PDF file via ReportLab.

Produces a professional PDF report with:
- Styled cover page (logo placeholder, target info, date)
- Executive summary page with findings-by-severity table
- Numbered finding sections with colour-coded severity banners
- Tested surface table
- Methodology section
- Appendix pages
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ..models import Finding, ReportContent

# ── Severity helpers ──────────────────────────────────────────────────────────

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_SEVERITY_COLOR: dict[str, object] = {
    "critical": colors.red,
    "high": colors.orange,
    "medium": colors.goldenrod,
    "low": colors.steelblue,
    "info": colors.grey,
}


class PdfExporter:
    """Exports a ReportContent object (plus raw findings) to a PDF file.

    Uses ReportLab's Platypus high-level layout engine.  The output filename
    is auto-generated as ``securepro_report_<YYYYMMDD_HHMMSS>.pdf`` inside
    *output_path*.
    """

    def __init__(self, output_path: str = ".") -> None:
        """Initialise the exporter.

        Args:
            output_path: Directory where the report file will be written.
                         Created automatically if it does not exist.
        """
        self.output_path = Path(output_path)
        self.styles = getSampleStyleSheet()
        self._build_custom_styles()

    # ── Public API ────────────────────────────────────────────────────────────

    def export(
        self,
        report: ReportContent,
        findings: List[Finding],
        target_url: str,
    ) -> str:
        """Generate a PDF report and return its absolute file path.

        Args:
            report:     Structured content sections from the LLM report writer.
            findings:   Raw Finding objects produced by the tester modules.
            target_url: The base URL that was tested (used on the cover page).

        Returns:
            Absolute path of the written PDF file as a string.
        """
        self.output_path.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"securepro_report_{timestamp}.pdf"
        file_path = self.output_path / filename

        sorted_findings = sorted(
            findings,
            key=lambda f: _SEVERITY_ORDER.get(f.severity.lower(), 99),
        )

        doc = SimpleDocTemplate(
            str(file_path),
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
            title="SecureProbe Security Report",
            author="SecureProbe v0.1.0",
        )

        story: list = []
        story += self._build_cover(report, target_url)
        story += self._build_executive_summary(report, sorted_findings)
        story += self._build_findings(sorted_findings)
        story += self._build_tested_surface(report)
        story += self._build_methodology(report)
        story += self._build_appendix(sorted_findings)

        doc.build(story)
        return str(file_path.resolve())

    # ── Style setup ───────────────────────────────────────────────────────────

    def _build_custom_styles(self) -> None:
        """Register custom ParagraphStyles used throughout the report."""
        self.styles.add(
            ParagraphStyle(
                name="CoverTitle",
                parent=self.styles["Title"],
                fontSize=28,
                spaceAfter=20,
                textColor=colors.HexColor("#1a1a2e"),
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="CoverSubtitle",
                parent=self.styles["Normal"],
                fontSize=14,
                spaceAfter=10,
                textColor=colors.HexColor("#16213e"),
                alignment=1,  # centre
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="SectionHeading",
                parent=self.styles["Heading1"],
                fontSize=16,
                spaceBefore=14,
                spaceAfter=8,
                textColor=colors.HexColor("#1a1a2e"),
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="FindingHeading",
                parent=self.styles["Heading2"],
                fontSize=13,
                spaceBefore=10,
                spaceAfter=6,
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="SubHeading",
                parent=self.styles["Heading3"],
                fontSize=11,
                spaceBefore=8,
                spaceAfter=4,
                textColor=colors.HexColor("#333333"),
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="BodyText2",
                parent=self.styles["BodyText"],
                fontSize=10,
                spaceAfter=6,
                leading=14,
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="Code",
                parent=self.styles["Code"],
                fontSize=8,
                leading=11,
                backColor=colors.HexColor("#f5f5f5"),
                leftIndent=10,
                rightIndent=10,
            )
        )

    # ── Section builders ──────────────────────────────────────────────────────

    def _build_cover(
        self,
        report: ReportContent,
        target_url: str,
    ) -> list:
        """Build the cover page elements."""
        cover = report.cover
        date_str = cover.get("date", datetime.now().strftime("%Y-%m-%d"))
        risk_rating = cover.get("overall_risk", cover.get("risk_rating", "Unknown"))

        elements: list = [
            Spacer(1, 3 * cm),
            Paragraph("SecureProbe Security Report", self.styles["CoverTitle"]),
            Spacer(1, 1 * cm),
            Paragraph(f"<b>Target:</b> {target_url}", self.styles["CoverSubtitle"]),
            Paragraph(f"<b>Date:</b> {date_str}", self.styles["CoverSubtitle"]),
            Paragraph(
                f"<b>Overall Risk:</b> {risk_rating}",
                self.styles["CoverSubtitle"],
            ),
            Paragraph(
                "<b>Generated by:</b> SecureProbe v0.1.0",
                self.styles["CoverSubtitle"],
            ),
            PageBreak(),
        ]
        return elements

    def _build_executive_summary(
        self,
        report: ReportContent,
        sorted_findings: List[Finding],
    ) -> list:
        """Build the executive summary section with a severity count table."""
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

        # Table data: header row + one row per severity
        table_data = [["Severity", "Count"]]
        for sev, count in severity_counts.items():
            table_data.append([sev, str(count)])

        sev_color_map = {
            "Critical": colors.red,
            "High": colors.orange,
            "Medium": colors.goldenrod,
            "Low": colors.steelblue,
            "Info": colors.grey,
        }

        table_style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9f9f9")]),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        # Colour the severity label cells
        for row_idx, sev in enumerate(severity_counts.keys(), start=1):
            sev_color = sev_color_map.get(sev, colors.black)
            table_style_cmds.append(
                ("TEXTCOLOR", (0, row_idx), (0, row_idx), sev_color)
            )
            table_style_cmds.append(
                ("FONTNAME", (0, row_idx), (0, row_idx), "Helvetica-Bold")
            )

        sev_table = Table(table_data, colWidths=[8 * cm, 4 * cm])
        sev_table.setStyle(TableStyle(table_style_cmds))

        elements: list = [
            Paragraph("Executive Summary", self.styles["SectionHeading"]),
            Spacer(1, 0.3 * cm),
            Paragraph(report.executive_summary, self.styles["BodyText2"]),
            Spacer(1, 0.5 * cm),
            Paragraph("Findings by Severity", self.styles["SubHeading"]),
            Spacer(1, 0.2 * cm),
            sev_table,
            Spacer(1, 0.5 * cm),
        ]
        return elements

    def _build_findings(self, sorted_findings: List[Finding]) -> list:
        """Build a section for each finding, colour-coded by severity."""
        elements: list = [
            Paragraph("Findings", self.styles["SectionHeading"]),
        ]

        if not sorted_findings:
            elements.append(
                Paragraph("No findings recorded.", self.styles["BodyText2"])
            )
            return elements

        for finding in sorted_findings:
            sev_color = _SEVERITY_COLOR.get(finding.severity.lower(), colors.black)
            rep = finding.reproduction

            # Severity badge as a single-cell coloured table
            badge_data = [[f"  {finding.severity.upper()}  "]]
            badge_table = Table(badge_data, colWidths=[4 * cm])
            badge_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                        ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )

            headers_json = json.dumps(rep.headers, indent=2) if rep.headers else "{}"
            body_json = json.dumps(rep.body, indent=2) if rep.body else "null"

            repro_data = [
                ["Method", rep.method],
                ["URL", rep.url],
                ["Headers", headers_json],
                ["Body", body_json],
                ["Expected", rep.expected_result],
                ["Actual", rep.actual_result],
            ]
            repro_table = Table(repro_data, colWidths=[4 * cm, 12 * cm])
            repro_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0f0f0")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ("ROWBACKGROUNDS", (1, 0), (1, -1), [colors.white, colors.HexColor("#fafafa")]),
                    ]
                )
            )

            meta_data = [
                ["ID", finding.id],
                ["Category", finding.category],
                ["Affected Endpoint", finding.affected_endpoint],
            ]
            meta_table = Table(meta_data, colWidths=[4 * cm, 12 * cm])
            meta_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0f0f0")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )

            elements += [
                Spacer(1, 0.4 * cm),
                badge_table,
                Paragraph(finding.title, self.styles["FindingHeading"]),
                meta_table,
                Spacer(1, 0.3 * cm),
                Paragraph("Description", self.styles["SubHeading"]),
                Paragraph(finding.description, self.styles["BodyText2"]),
                Spacer(1, 0.2 * cm),
                Paragraph("Reproduction Steps", self.styles["SubHeading"]),
                repro_table,
                Spacer(1, 0.2 * cm),
                Paragraph("Recommendation", self.styles["SubHeading"]),
                Paragraph(finding.recommendation, self.styles["BodyText2"]),
                Spacer(1, 0.4 * cm),
            ]

        return elements

    def _build_tested_surface(self, report: ReportContent) -> list:
        """Build the tested surface table section."""
        elements: list = [
            Paragraph("Tested Surface", self.styles["SectionHeading"]),
            Spacer(1, 0.3 * cm),
        ]

        if not report.tested_surface:
            elements.append(
                Paragraph("No tested surface data available.", self.styles["BodyText2"])
            )
            return elements

        table_data = [["Endpoint", "Method", "Auth Required", "Checks Run"]]
        for entry in report.tested_surface:
            endpoint = entry.get("endpoint", entry.get("path", ""))
            method = entry.get("method", "")
            auth = "Yes" if entry.get("auth_required", False) else "No"
            checks = str(entry.get("checks_run", entry.get("checks", "")))
            table_data.append([endpoint, method, auth, checks])

        surface_table = Table(
            table_data,
            colWidths=[7 * cm, 3 * cm, 3.5 * cm, 3.5 * cm],
        )
        surface_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9f9f9")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )

        elements.append(surface_table)
        elements.append(Spacer(1, 0.5 * cm))
        return elements

    def _build_methodology(self, report: ReportContent) -> list:
        """Build the methodology narrative section."""
        elements: list = [
            Paragraph("Methodology", self.styles["SectionHeading"]),
            Spacer(1, 0.3 * cm),
            Paragraph(report.methodology, self.styles["BodyText2"]),
            Spacer(1, 0.5 * cm),
        ]
        return elements

    def _build_appendix(self, sorted_findings: List[Finding]) -> list:
        """Build the appendix with full raw reproduction details."""
        elements: list = [
            PageBreak(),
            Paragraph("Appendix — Raw Reproduction Steps", self.styles["SectionHeading"]),
            Spacer(1, 0.3 * cm),
        ]

        if not sorted_findings:
            elements.append(
                Paragraph("No findings to list.", self.styles["BodyText2"])
            )
            return elements

        for finding in sorted_findings:
            rep = finding.reproduction
            headers_json = json.dumps(rep.headers, indent=2) if rep.headers else "{}"
            body_json = json.dumps(rep.body, indent=2) if rep.body else "null"

            raw_block = (
                f"Method:   {rep.method}\n"
                f"URL:      {rep.url}\n"
                f"Headers:  {headers_json}\n"
                f"Body:     {body_json}\n"
                f"Expected: {rep.expected_result}\n"
                f"Actual:   {rep.actual_result}"
            )
            # Escape HTML special chars for Paragraph safety
            raw_block_safe = (
                raw_block.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )

            elements += [
                Paragraph(finding.title, self.styles["SubHeading"]),
                Paragraph(
                    f"<b>ID:</b> {finding.id} &nbsp;&nbsp; "
                    f"<b>Severity:</b> {finding.severity} &nbsp;&nbsp; "
                    f"<b>Category:</b> {finding.category}",
                    self.styles["BodyText2"],
                ),
                Paragraph(
                    raw_block_safe.replace("\n", "<br/>"),
                    self.styles["Code"],
                ),
                Spacer(1, 0.4 * cm),
            ]

        return elements
