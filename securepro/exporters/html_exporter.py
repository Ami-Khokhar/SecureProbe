"""HtmlExporter — renders a ReportContent to a self-contained HTML file.

Produces a single, fully self-contained HTML document with all CSS inlined
in a <style> block.  No external resources (fonts, stylesheets, scripts) are
referenced, so the file renders identically offline.

All user-supplied strings are passed through ``html.escape()`` before being
embedded in the document, preventing XSS injection.
"""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Literal

from ..models import Finding, ReportContent

# ── Severity metadata ──────────────────────────────────────────────────────────

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_SEVERITY_COLOURS: dict[str, dict[str, str]] = {
    "critical": {"bg": "#fdf0ee", "border": "#c0392b", "text": "#922b21"},
    "high":     {"bg": "#fef6ec", "border": "#e67e22", "text": "#a04000"},
    "medium":   {"bg": "#eaf4fb", "border": "#2980b9", "text": "#1a5276"},
    "low":      {"bg": "#eafaf1", "border": "#27ae60", "text": "#1e8449"},
    "info":     {"bg": "#f4f6f6", "border": "#95a5a6", "text": "#566573"},
}

# ── Inline CSS ─────────────────────────────────────────────────────────────────

_CSS = """\
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

body {
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI",
                 Roboto, Helvetica, Arial, sans-serif;
    font-size: 15px;
    line-height: 1.6;
    color: #212529;
    background: #f8f9fa;
    max-width: 960px;
    margin: 0 auto;
    padding: 2rem 1.5rem;
}

/* ── Header ── */
header {
    background: #1a1a2e;
    color: #ffffff;
    padding: 2rem 2.5rem;
    border-radius: 8px;
    margin-bottom: 2rem;
}

header .brand {
    font-size: 1.1rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #a0aec0;
    margin-bottom: 0.4rem;
}

header h1 {
    font-size: 1.8rem;
    font-weight: 700;
    margin-bottom: 1rem;
    word-break: break-all;
}

header .meta {
    display: flex;
    flex-wrap: wrap;
    gap: 1.2rem;
    font-size: 0.9rem;
    color: #cbd5e0;
}

header .meta span strong {
    color: #e2e8f0;
}

/* ── Risk badge (header) ── */
.risk-badge {
    display: inline-block;
    font-size: 0.78rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    padding: 3px 10px;
    border-radius: 4px;
    vertical-align: middle;
}

/* ── Main sections ── */
main section {
    background: #ffffff;
    border-radius: 8px;
    padding: 2rem 2.5rem;
    margin-bottom: 1.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,0.07);
}

main section h2 {
    font-size: 1.25rem;
    font-weight: 700;
    padding-bottom: 0.6rem;
    margin-bottom: 1.2rem;
    border-bottom: 2px solid #e9ecef;
    color: #1a1a2e;
}

main section h3 {
    font-size: 1rem;
    font-weight: 700;
    margin-bottom: 0.5rem;
    color: #1a1a2e;
}

p {
    margin-bottom: 0.8rem;
}

/* ── Severity badge (inline) ── */
.badge {
    display: inline-block;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    padding: 2px 8px;
    border-radius: 4px;
    vertical-align: middle;
    margin-right: 0.5rem;
}

/* ── Finding cards ── */
.finding {
    border-left: 4px solid #ccc;
    border-radius: 6px;
    padding: 1.5rem;
    margin-bottom: 1rem;
    background: #f9f9f9;
}

.finding .finding-header {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.4rem;
    margin-bottom: 0.8rem;
}

.finding .finding-header h3 {
    margin-bottom: 0;
}

.finding .endpoint {
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 0.82rem;
    background: rgba(0,0,0,0.06);
    padding: 2px 6px;
    border-radius: 3px;
    margin-bottom: 0.6rem;
    display: inline-block;
}

.finding .label {
    font-size: 0.8rem;
    font-weight: 600;
    color: #495057;
    margin-top: 0.8rem;
    margin-bottom: 0.2rem;
}

.finding p {
    margin-bottom: 0;
}

/* severity-specific card colours */
.severity-critical { background: #fdf0ee; border-left-color: #c0392b; }
.severity-high     { background: #fef6ec; border-left-color: #e67e22; }
.severity-medium   { background: #eaf4fb; border-left-color: #2980b9; }
.severity-low      { background: #eafaf1; border-left-color: #27ae60; }
.severity-info     { background: #f4f6f6; border-left-color: #95a5a6; }

/* badge colours */
.badge-critical { background: #fdf0ee; color: #922b21; border: 1px solid #c0392b; }
.badge-high     { background: #fef6ec; color: #a04000; border: 1px solid #e67e22; }
.badge-medium   { background: #eaf4fb; color: #1a5276; border: 1px solid #2980b9; }
.badge-low      { background: #eafaf1; color: #1e8449; border: 1px solid #27ae60; }
.badge-info     { background: #f4f6f6; color: #566573; border: 1px solid #95a5a6; }

/* risk badge colours (header) */
.risk-critical { background: #c0392b; color: #fff; }
.risk-high     { background: #e67e22; color: #fff; }
.risk-medium   { background: #2980b9; color: #fff; }
.risk-low      { background: #27ae60; color: #fff; }
.risk-info     { background: #7f8c8d; color: #fff; }

/* ── Table ── */
table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.88rem;
    margin-top: 0.5rem;
}

thead th {
    background: #1a1a2e;
    color: #ffffff;
    text-align: left;
    padding: 0.6rem 0.9rem;
    font-weight: 600;
    letter-spacing: 0.03em;
}

tbody tr:nth-child(odd)  { background: #f8f9fa; }
tbody tr:nth-child(even) { background: #ffffff; }

tbody td {
    padding: 0.55rem 0.9rem;
    border-bottom: 1px solid #e9ecef;
    vertical-align: top;
}

/* ── details / summary (reproduction steps) ── */
details {
    margin-top: 0.8rem;
    border: 1px solid rgba(0,0,0,0.1);
    border-radius: 5px;
    overflow: hidden;
}

summary {
    cursor: pointer;
    padding: 0.55rem 0.9rem;
    font-weight: 600;
    font-size: 0.88rem;
    background: rgba(0,0,0,0.04);
    list-style: none;
    user-select: none;
}

summary::-webkit-details-marker { display: none; }

summary::before {
    content: "▶ ";
    font-size: 0.7rem;
}

details[open] summary::before {
    content: "▼ ";
}

details .repro-body {
    padding: 1rem;
    font-size: 0.85rem;
}

details .repro-body p {
    margin-bottom: 0.4rem;
}

details .repro-body code {
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 0.82rem;
    background: rgba(0,0,0,0.06);
    padding: 1px 5px;
    border-radius: 3px;
}

details .repro-body pre {
    background: #1a1a2e;
    color: #e2e8f0;
    padding: 0.8rem 1rem;
    border-radius: 5px;
    overflow-x: auto;
    margin-top: 0.3rem;
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 0.8rem;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
}

/* ── No-findings notice ── */
.no-findings {
    color: #6c757d;
    font-style: italic;
}

/* ── Footer ── */
footer {
    text-align: center;
    margin-top: 3rem;
    font-size: 0.82rem;
    color: #6c757d;
}
"""


class HtmlExporter:
    """Exports a :class:`~securepro.models.ReportContent` object (plus raw
    findings) to a fully self-contained HTML file.

    The output filename is auto-generated as
    ``securepro_report_<YYYYMMDD_HHMMSS>.html`` inside *output_path*.

    Example::

        exporter = HtmlExporter()
        path = exporter.export(report, findings, tested_endpoints, "/tmp/reports")
    """

    # ── Public API ─────────────────────────────────────────────────────────────

    def export(
        self,
        report_content: ReportContent,
        findings: list[Finding],
        tested_endpoints: list[str],
        output_path: str,
        target_results=None,
    ) -> str:
        """Export the report as a self-contained HTML file.

        Args:
            report_content:   Structured content produced by the LLM report writer.
            findings:         Raw :class:`~securepro.models.Finding` objects from
                              the tester modules.
            tested_endpoints: List of endpoint path strings that were tested.
            output_path:      Directory in which to write the HTML file.
                              Created automatically if it does not exist.
            target_results:   Optional list of TargetResult objects for multi-target
                              runs.  When provided and more than one target is present,
                              a per-target breakdown section is inserted before the
                              findings section.  Single-target call sites may omit
                              this argument.

        Returns:
            Absolute path of the written ``.html`` file as a string.

        Raises:
            IOError: If the file cannot be written (e.g. permission denied).
        """
        out_dir = Path(output_path)
        out_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"securepro_report_{timestamp}.html"
        file_path = out_dir / filename

        sorted_findings = sorted(
            findings,
            key=lambda f: _SEVERITY_ORDER.get(f.severity.lower(), 99),
        )

        document = self._render(report_content, sorted_findings, tested_endpoints, target_results)

        try:
            file_path.write_text(document, encoding="utf-8")
        except OSError as exc:
            raise IOError(
                f"HtmlExporter: failed to write report to {file_path}: {exc}"
            ) from exc

        return str(file_path.resolve())

    # ── Top-level render ───────────────────────────────────────────────────────

    def _render(
        self,
        report: ReportContent,
        sorted_findings: list[Finding],
        tested_endpoints: list[str],
        target_results=None,
    ) -> str:
        """Build and return the complete HTML document as a string.

        Args:
            report:           Structured content sections.
            sorted_findings:  Findings already sorted by severity (Critical first).
            tested_endpoints: Raw list of endpoint path strings.
            target_results:   Optional list of TargetResult objects; when provided
                              and contains more than one entry a per-target section
                              is inserted before the findings section.

        Returns:
            Complete HTML document.
        """
        cover = report.cover
        target_url = html.escape(cover.get("target", cover.get("target_url", "")))
        date_str = html.escape(cover.get("date", datetime.now().strftime("%Y-%m-%d")))
        overall_risk = self._compute_risk_rating(sorted_findings)
        risk_cls = self._risk_css_class(overall_risk)

        head = self._render_head(target_url)
        header = self._render_header(target_url, date_str, overall_risk, risk_cls)
        summary_sec = self._render_summary_section(report, sorted_findings)
        findings_sec = self._render_findings_section(sorted_findings)
        surface_sec = self._render_surface_section(report, tested_endpoints)
        methodology_sec = self._render_methodology_section(report)
        footer = self._render_footer(date_str)

        targets_sec = ""
        if target_results is not None and len(target_results) > 1:
            targets_sec = f"    {self._render_targets_section(target_results)}\n"

        return (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            f"{head}\n"
            "<body>\n"
            f"  {header}\n"
            "  <main>\n"
            f"    {summary_sec}\n"
            f"{targets_sec}"
            f"    {findings_sec}\n"
            f"    {surface_sec}\n"
            f"    {methodology_sec}\n"
            "  </main>\n"
            f"  {footer}\n"
            "</body>\n"
            "</html>\n"
        )

    # ── <head> ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _render_head(target_url: str) -> str:
        """Return the ``<head>`` element with all inline styles.

        Args:
            target_url: Already-escaped target URL string for the page title.

        Returns:
            ``<head>…</head>`` HTML string.
        """
        return (
            "<head>\n"
            '  <meta charset="UTF-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
            f"  <title>SecureProbe Report — {target_url}</title>\n"
            "  <style>\n"
            + "\n".join("    " + line for line in _CSS.splitlines())
            + "\n  </style>\n"
            "</head>"
        )

    # ── <header> ───────────────────────────────────────────────────────────────

    @staticmethod
    def _render_header(
        target_url: str,
        date_str: str,
        overall_risk: str,
        risk_cls: str,
    ) -> str:
        """Return the page ``<header>`` element.

        Args:
            target_url:   Already-escaped target URL.
            date_str:     Already-escaped report date.
            overall_risk: Human-readable risk label (e.g. "Critical").
            risk_cls:     CSS class suffix for the risk badge colour.

        Returns:
            ``<header>…</header>`` HTML string.
        """
        return (
            "<header>\n"
            '    <div class="brand">SecureProbe Security Report</div>\n'
            f"    <h1>{target_url}</h1>\n"
            '    <div class="meta">\n'
            f"      <span><strong>Date:</strong> {date_str}</span>\n"
            "      <span><strong>Overall Risk:</strong> "
            f'<span class="risk-badge risk-{risk_cls}">{html.escape(overall_risk)}</span>'
            "</span>\n"
            "      <span><strong>Generated by:</strong> SecureProbe v0.1.0</span>\n"
            "    </div>\n"
            "  </header>"
        )

    # ── #summary ───────────────────────────────────────────────────────────────

    @staticmethod
    def _render_summary_section(
        report: ReportContent,
        sorted_findings: list[Finding],
    ) -> str:
        """Return the Executive Summary ``<section>`` element.

        Args:
            report:          Structured content sections.
            sorted_findings: Severity-sorted findings list.

        Returns:
            ``<section id="summary">…</section>`` HTML string.
        """
        counts: dict[str, int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0,
        }
        for f in sorted_findings:
            key = f.severity.capitalize()
            if key in counts:
                counts[key] += 1

        table_rows = "\n".join(
            f"        <tr><td>{sev}</td><td>{count}</td></tr>"
            for sev, count in counts.items()
        )

        summary_text = html.escape(report.executive_summary)

        return (
            '<section id="summary">\n'
            "      <h2>Executive Summary</h2>\n"
            f"      <p>{summary_text}</p>\n"
            "      <table>\n"
            "        <thead>\n"
            "          <tr><th>Severity</th><th>Count</th></tr>\n"
            "        </thead>\n"
            "        <tbody>\n"
            f"{table_rows}\n"
            "        </tbody>\n"
            "      </table>\n"
            "    </section>"
        )

    # ── #targets ───────────────────────────────────────────────────────────────

    @staticmethod
    def _render_targets_section(target_results) -> str:
        """Return a Per-Target Summary ``<section>`` element for multi-target runs.

        Args:
            target_results: List of TargetResult objects.

        Returns:
            ``<section id="targets">…</section>`` HTML string.
        """
        rows: list[str] = []
        for tr in target_results:
            label = html.escape(str(getattr(tr, "label", "default")))
            base_url = html.escape(str(getattr(tr, "base_url", "")))
            risk = str(getattr(tr, "risk_rating", "info")).lower()
            risk_label = html.escape(risk.upper())
            finding_count = len(getattr(tr, "findings", []))
            duration = getattr(tr, "duration_seconds", 0.0)
            rows.append(
                f"          <tr>"
                f"<td>{label}</td>"
                f"<td>{base_url}</td>"
                f'<td><span class="badge badge-{risk}">{risk_label}</span></td>'
                f"<td>{finding_count}</td>"
                f"<td>{duration:.1f}s</td>"
                f"</tr>"
            )

        table_body = "\n".join(rows) if rows else (
            "          <tr><td colspan='5' style='color:#6c757d;font-style:italic'>"
            "No targets recorded.</td></tr>"
        )

        return (
            '<section id="targets">\n'
            "      <h2>Per-Target Summary</h2>\n"
            "      <table>\n"
            "        <thead>\n"
            "          <tr>\n"
            "            <th>Target</th>\n"
            "            <th>URL</th>\n"
            "            <th>Risk</th>\n"
            "            <th>Findings</th>\n"
            "            <th>Duration</th>\n"
            "          </tr>\n"
            "        </thead>\n"
            "        <tbody>\n"
            f"{table_body}\n"
            "        </tbody>\n"
            "      </table>\n"
            "    </section>"
        )

    # ── #findings ──────────────────────────────────────────────────────────────

    def _render_findings_section(self, sorted_findings: list[Finding]) -> str:
        """Return the Findings ``<section>`` element.

        Args:
            sorted_findings: Severity-sorted list of findings.

        Returns:
            ``<section id="findings">…</section>`` HTML string.
        """
        if not sorted_findings:
            body = '      <p class="no-findings">No findings recorded.</p>'
        else:
            cards = "\n".join(
                self._render_finding_card(f) for f in sorted_findings
            )
            body = cards

        return (
            '<section id="findings">\n'
            "      <h2>Findings</h2>\n"
            f"{body}\n"
            "    </section>"
        )

    @staticmethod
    def _render_finding_card(finding: Finding) -> str:
        """Return a single finding ``<div class="finding …">`` card.

        Args:
            finding: The :class:`~securepro.models.Finding` to render.

        Returns:
            HTML string for one finding card.
        """
        sev = finding.severity.lower()
        title = html.escape(finding.title)
        endpoint = html.escape(finding.affected_endpoint)
        description = html.escape(finding.description)
        recommendation = html.escape(finding.recommendation)

        rep = finding.reproduction
        rep_method = html.escape(rep.method)
        rep_url = html.escape(rep.url)
        rep_expected = html.escape(rep.expected_result)
        rep_actual = html.escape(rep.actual_result)
        rep_headers = html.escape(
            json.dumps(rep.headers, indent=2) if rep.headers else "{}"
        )
        rep_body = html.escape(
            json.dumps(rep.body, indent=2) if rep.body else "null"
        )

        return (
            f'      <div class="finding severity-{sev}">\n'
            f'        <div class="finding-header">\n'
            f'          <span class="badge badge-{sev}">{sev.upper()}</span>\n'
            f"          <h3>{title}</h3>\n"
            f"        </div>\n"
            f'        <div class="label">Affected Endpoint</div>\n'
            f'        <code class="endpoint">{endpoint}</code>\n'
            f'        <div class="label">Description</div>\n'
            f"        <p>{description}</p>\n"
            f"        <details>\n"
            f"          <summary>Reproduction Steps</summary>\n"
            f'          <div class="repro-body">\n'
            f"            <p><strong>Method:</strong> <code>{rep_method}</code></p>\n"
            f"            <p><strong>URL:</strong> <code>{rep_url}</code></p>\n"
            f"            <p><strong>Headers:</strong></p>\n"
            f"            <pre>{rep_headers}</pre>\n"
            f"            <p><strong>Body:</strong></p>\n"
            f"            <pre>{rep_body}</pre>\n"
            f"            <p><strong>Expected:</strong> {rep_expected}</p>\n"
            f"            <p><strong>Actual:</strong> {rep_actual}</p>\n"
            f"          </div>\n"
            f"        </details>\n"
            f'        <div class="label">Recommendation</div>\n'
            f"        <p>{recommendation}</p>\n"
            f"      </div>"
        )

    # ── #surface ───────────────────────────────────────────────────────────────

    @staticmethod
    def _render_surface_section(
        report: ReportContent,
        tested_endpoints: list[str],
    ) -> str:
        """Return the Tested Surface ``<section>`` element.

        The method merges structured data from ``report.tested_surface`` with
        the raw ``tested_endpoints`` strings so that either source alone is
        sufficient to populate the table.

        Args:
            report:           Structured content sections.
            tested_endpoints: Plain endpoint path strings from the run result.

        Returns:
            ``<section id="surface">…</section>`` HTML string.
        """
        rows: list[str] = []

        if report.tested_surface:
            for entry in report.tested_surface:
                ep = html.escape(str(entry.get("endpoint", entry.get("path", ""))))
                method = html.escape(str(entry.get("method", "")))
                auth = "Yes" if entry.get("auth_required", False) else "No"
                checks = html.escape(
                    str(entry.get("checks_run", entry.get("checks", "")))
                )
                rows.append(
                    f"          <tr><td>{ep}</td><td>{method}</td>"
                    f"<td>{auth}</td><td>{checks}</td></tr>"
                )
        else:
            for ep_str in tested_endpoints:
                ep = html.escape(ep_str)
                rows.append(
                    f"          <tr><td>{ep}</td><td>—</td><td>—</td><td>—</td></tr>"
                )

        table_body = "\n".join(rows) if rows else (
            "          <tr><td colspan='4' style='color:#6c757d;font-style:italic'>"
            "No endpoints recorded.</td></tr>"
        )

        return (
            '<section id="surface">\n'
            "      <h2>Tested Surface</h2>\n"
            "      <table>\n"
            "        <thead>\n"
            "          <tr>\n"
            "            <th>Endpoint</th>\n"
            "            <th>Method</th>\n"
            "            <th>Auth Required</th>\n"
            "            <th>Checks Applied</th>\n"
            "          </tr>\n"
            "        </thead>\n"
            "        <tbody>\n"
            f"{table_body}\n"
            "        </tbody>\n"
            "      </table>\n"
            "    </section>"
        )

    # ── #methodology ───────────────────────────────────────────────────────────

    @staticmethod
    def _render_methodology_section(report: ReportContent) -> str:
        """Return the Methodology ``<section>`` element.

        Args:
            report: Structured content sections.

        Returns:
            ``<section id="methodology">…</section>`` HTML string.
        """
        methodology_text = html.escape(report.methodology)
        return (
            '<section id="methodology">\n'
            "      <h2>Methodology</h2>\n"
            f"      <p>{methodology_text}</p>\n"
            "    </section>"
        )

    # ── <footer> ───────────────────────────────────────────────────────────────

    @staticmethod
    def _render_footer(date_str: str) -> str:
        """Return the page ``<footer>`` element.

        Args:
            date_str: Already-escaped report date string.

        Returns:
            ``<footer>…</footer>`` HTML string.
        """
        return (
            "<footer>\n"
            f"    Generated by SecureProbe &bull; {date_str}\n"
            "  </footer>"
        )

    # ── Risk rating helpers ────────────────────────────────────────────────────

    @staticmethod
    def _compute_risk_rating(sorted_findings: list[Finding]) -> str:
        """Derive the overall risk label from the set of findings.

        Rules (evaluated in order):

        - Any Critical finding → "Critical"
        - Any High finding → "High"
        - Any Medium finding → "Medium"
        - Any Low finding → "Low"
        - Otherwise → "Info / Clean"

        Args:
            sorted_findings: All findings (order does not matter here).

        Returns:
            Human-readable risk label string.
        """
        severities = {f.severity.lower() for f in sorted_findings}
        if "critical" in severities:
            return "Critical"
        if "high" in severities:
            return "High"
        if "medium" in severities:
            return "Medium"
        if "low" in severities:
            return "Low"
        return "Info / Clean"

    @staticmethod
    def _risk_css_class(risk_label: str) -> str:
        """Map a risk label to its CSS class suffix.

        Args:
            risk_label: One of the strings returned by
                        :meth:`_compute_risk_rating`.

        Returns:
            Lowercase CSS class suffix (e.g. ``"critical"``, ``"info"``).
        """
        mapping: dict[str, str] = {
            "Critical": "critical",
            "High": "high",
            "Medium": "medium",
            "Low": "low",
            "Info / Clean": "info",
        }
        return mapping.get(risk_label, "info")
