"""Orchestrator — coordinates all phases of a SecureProbe test run.

Responsible for:
- Building the EndpointMap via StaticAnalyzer (static analysis + explicit routes).
- Creating / destroying test accounts via AccountManager.
- Dispatching each tester module sequentially and collecting Finding objects.
- Handing findings to the LLM ReportWriter.
- Invoking exporters to produce output files.
- Returning a fully populated RunResult.
"""

from __future__ import annotations

import logging
import time
from typing import Optional

import httpx
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .models import RunConfig, RunResult, EndpointMap, EnhancedEndpoint, Finding
from .static_analyzer import StaticAnalyzer
from .accounts.account_manager import AccountManager, AccountCreationError
from .testers.misconfig_tester import MisconfigTester
from .testers.auth_tester import AuthTester
from .testers.data_exposure_tester import DataExposureTester
from .testers.rate_limit_tester import RateLimitTester
from .testers.idor_tester import IDORTester
from .testers.injection_tester import InjectionTester
from .testers.blind_sql_tester import BlindSQLTester
from .testers.second_order_tester import SecondOrderTester
from .testers.dom_xss_tester import DOMXSSTester
from .result_collector import ResultCollector
from .llm.base_provider import BaseProvider
from .llm.report_writer import ReportWriter
from .exporters.markdown_exporter import MarkdownExporter
from .exporters.pdf_exporter import PdfExporter
from .exporters.html_exporter import HtmlExporter

logger = logging.getLogger(__name__)


class Orchestrator:
    """Coordinates the full lifecycle of a SecureProbe security test run.

    The :meth:`run` method drives the following pipeline in order:

    1. Static analysis  — build :class:`~securepro.models.EndpointMap`.
    2. Account creation — create two temporary test accounts (UserA / UserB).
    3. Tester execution — MisconfigTester → AuthTester → DataExposureTester → RateLimitTester → IDORTester → InjectionTester → BlindSQLTester → SecondOrderTester → DOMXSSTester.
    4. Result collection — deduplicate, assign IDs, sort findings.
    5. Report generation — call :class:`~securepro.llm.report_writer.ReportWriter`.
    6. Export            — write Markdown and/or PDF files.
    7. Cleanup           — delete temporary test accounts.

    Args:
        config: Validated :class:`~securepro.models.RunConfig` for this run.
        llm_provider: An instantiated LLM provider (e.g.
            :class:`~securepro.llm.claude_provider.ClaudeProvider`).
    """

    def __init__(self, config: RunConfig, llm_provider: BaseProvider) -> None:
        self.config = config
        self.llm_provider = llm_provider
        self.console = Console()

    # ── LLM analysis helpers ─────────────────────────────────────────────────

    @staticmethod
    def _filter_endpoints(endpoints: list, tester_key: str) -> list:
        """Return only endpoints whose ``requires_testing[tester_key]`` is True.

        If an endpoint is a plain :class:`Endpoint` (not :class:`EnhancedEndpoint`)
        or has no ``requires_testing`` dict, it is included by default.
        """
        filtered = []
        for ep in endpoints:
            if isinstance(ep, EnhancedEndpoint) and ep.requires_testing:
                if not ep.requires_testing.get(tester_key, True):
                    continue
            filtered.append(ep)
        return filtered

    # ── Public interface ──────────────────────────────────────────────────────

    def run(self) -> RunResult:
        """Drive the full test pipeline and return a :class:`~securepro.models.RunResult`.

        The run status is determined as follows:

        - ``"completed"``  — all three testers ran without raising an exception.
        - ``"partial"``    — at least one tester raised an exception but static
          analysis succeeded.
        - ``"failed"``     — static analysis or account-manager initialisation
          failed fatally (no findings were collected).

        Returns:
            A :class:`~securepro.models.RunResult` populated with all findings,
            report file paths, and metadata about the run.
        """
        start_time = time.monotonic()
        tester_error_occurred = False
        fatal_error: Optional[str] = None
        account_creation_note: Optional[str] = None
        accounts_cleaned_up = False
        report_paths: dict[str, str] = {}
        endpoint_map: Optional[EndpointMap] = None
        account_manager: Optional[AccountManager] = None
        all_findings: list[Finding] = []
        threshold_breached: bool = False
        tested_endpoints: list[str] = []
        tester_coverage: list[dict] = []

        # Shared HTTP client for the entire run lifecycle.
        http_client = httpx.Client(timeout=30.0)

        try:
            # ── Phase 1: Static Analysis ──────────────────────────────────────
            self.console.print("[bold blue]Phase 1:[/] Running static analysis …")
            try:
                analyzer = StaticAnalyzer(self.config)
                endpoint_map = analyzer.build_endpoint_map()
                self.console.print(
                    f"[bold green]Static analysis complete.[/] "
                    f"Discovered {len(endpoint_map.endpoints)} endpoint(s) "
                    f"(source: {endpoint_map.source!r})."
                )
                if endpoint_map.parse_warnings:
                    for warning in endpoint_map.parse_warnings:
                        self.console.print(f"  [yellow]Warning:[/] {warning}")
            except Exception as exc:  # noqa: BLE001
                fatal_error = f"Static analysis failed: {exc}"
                self.console.print(f"[bold red]Fatal:[/] {fatal_error}")
                return RunResult(
                    status="failed",
                    findings=[],
                    report_paths={},
                    tested_endpoints=[],
                    accounts_cleaned_up=False,
                    duration_seconds=time.monotonic() - start_time,
                    error=fatal_error,
                )

            endpoints = endpoint_map.endpoints

            # Log LLM enrichment summary if endpoints are EnhancedEndpoints
            enhanced_count = sum(1 for ep in endpoints if isinstance(ep, EnhancedEndpoint))
            if enhanced_count:
                self.console.print(
                    f"  [cyan]LLM analysis:[/] {enhanced_count} endpoint(s) enriched with security intelligence."
                )

            # ── Phase 2: Account Creation ──────────────────────────────────────
            self.console.print("[bold blue]Phase 2:[/] Creating test accounts …")
            accounts = None
            account_manager = AccountManager(self.config, http_client)
            try:
                account_a, account_b = account_manager.create_accounts()
                accounts = [account_a, account_b]
            except AccountCreationError as exc:
                account_creation_note = (
                    f"Account creation failed — auth/data-exposure tests skipped. Reason: {exc}"
                )
                self.console.print(
                    f"[bold yellow]Warning:[/] {account_creation_note}"
                )
                accounts = None
                tester_error_occurred = True

            # ── Phase 3: Tester Execution ─────────────────────────────────────
            self.console.print("[bold blue]Phase 3:[/] Running security testers …")
            collector = ResultCollector()

            # --- MisconfigTester (no accounts required) -----------------------
            misconfig_eps = self._filter_endpoints(endpoints, "misconfig")
            self.console.print(f"[bold green]Running MisconfigTester…[/] ({len(misconfig_eps)}/{len(endpoints)} endpoints)")
            try:
                misconfig_tester = MisconfigTester(
                    base_url=self.config.base_url,
                    client=http_client,
                    accounts=None,
                    auth_config=self.config.auth,
                )
                misconfig_findings = misconfig_tester.run(misconfig_eps)
                collector.add_findings(misconfig_findings or [])
                tester_coverage.append({"tester": "MisconfigTester", "status": "ran", "findings": len(misconfig_findings or [])})
                self.console.print(
                    f"  MisconfigTester: {len(misconfig_findings or [])} finding(s)."
                )
            except Exception as exc:  # noqa: BLE001
                tester_error_occurred = True
                tester_coverage.append({"tester": "MisconfigTester", "status": "error", "reason": str(exc)})
                self.console.print(
                    f"[bold red]Error in MisconfigTester:[/] {exc}"
                )

            # --- AuthTester (accounts required) --------------------------------
            if accounts is None:
                tester_coverage.append({
                    "tester": "AuthTester",
                    "status": "skipped",
                    "reason": "account creation failed — add auth.token_a to config to use pre-existing tokens",
                })
                self.console.print(
                    "[bold yellow]Skipping AuthTester — no test accounts. "
                    "Set auth.token_a in config to use pre-existing tokens.[/bold yellow]"
                )
            else:
                auth_eps = self._filter_endpoints(endpoints, "auth")
                self.console.print(f"[bold green]Running AuthTester…[/] ({len(auth_eps)}/{len(endpoints)} endpoints)")
                try:
                    auth_tester = AuthTester(
                        base_url=self.config.base_url,
                        client=http_client,
                        accounts=accounts,
                        auth_config=self.config.auth,
                    )
                    auth_findings = auth_tester.run(auth_eps)
                    collector.add_findings(auth_findings or [])
                    tester_coverage.append({"tester": "AuthTester", "status": "ran", "findings": len(auth_findings or [])})
                    self.console.print(
                        f"  AuthTester: {len(auth_findings or [])} finding(s)."
                    )
                except Exception as exc:  # noqa: BLE001
                    tester_error_occurred = True
                    tester_coverage.append({"tester": "AuthTester", "status": "error", "reason": str(exc)})
                    self.console.print(
                        f"[bold red]Error in AuthTester:[/] {exc}"
                    )

            # --- DataExposureTester (accounts required) -------------------------
            if accounts is None:
                tester_coverage.append({
                    "tester": "DataExposureTester",
                    "status": "skipped",
                    "reason": "account creation failed — add auth.token_a to config to use pre-existing tokens",
                })
                self.console.print(
                    "[bold yellow]Skipping DataExposureTester — no test accounts. "
                    "Set auth.token_a in config to use pre-existing tokens.[/bold yellow]"
                )
            else:
                data_eps = self._filter_endpoints(endpoints, "data_exposure")
                self.console.print(f"[bold green]Running DataExposureTester…[/] ({len(data_eps)}/{len(endpoints)} endpoints)")
                try:
                    data_exposure_tester = DataExposureTester(
                        base_url=self.config.base_url,
                        client=http_client,
                        accounts=accounts,
                        auth_config=self.config.auth,
                    )
                    data_findings = data_exposure_tester.run(data_eps)
                    collector.add_findings(data_findings or [])
                    tester_coverage.append({"tester": "DataExposureTester", "status": "ran", "findings": len(data_findings or [])})
                    self.console.print(
                        f"  DataExposureTester: {len(data_findings or [])} finding(s)."
                    )
                except Exception as exc:  # noqa: BLE001
                    tester_error_occurred = True
                    tester_coverage.append({"tester": "DataExposureTester", "status": "error", "reason": str(exc)})
                    self.console.print(
                        f"[bold red]Error in DataExposureTester:[/] {exc}"
                    )

            # --- RateLimitTester (no accounts required; runs last) --------------
            rate_eps = self._filter_endpoints(endpoints, "rate_limiting")
            self.console.print(f"[bold green]Running RateLimitTester…[/] ({len(rate_eps)}/{len(endpoints)} endpoints)")
            try:
                rate_limit_tester = RateLimitTester(
                    base_url=self.config.base_url,
                    client=http_client,
                    accounts=None,
                    auth_config=self.config.auth,
                    rate_limit_config=self.config.rate_limit,
                )
                rate_limit_findings = rate_limit_tester.run(rate_eps)
                collector.add_findings(rate_limit_findings or [])
                tester_coverage.append({"tester": "RateLimitTester", "status": "ran", "findings": len(rate_limit_findings or [])})
                self.console.print(
                    f"  RateLimitTester: {len(rate_limit_findings or [])} finding(s)."
                )
            except Exception as exc:  # noqa: BLE001
                tester_error_occurred = True
                tester_coverage.append({"tester": "RateLimitTester", "status": "error", "reason": str(exc)})
                self.console.print(
                    f"[bold red]Error in RateLimitTester:[/] {exc}"
                )

            # --- IDORTester (accounts required) --------------------------------
            # Phase 3.7 — error handling at the tester level (orchestrator does
            # not need to intervene for these cases):
            #   • Resource creation fails for a family  → _run_family logs warning, skips family
            #   • ID extraction fails                   → _run_family logs warning, skips family
            #   • Resource deletion fails after test    → registry tracks undeleted; cleanup below handles it
            if accounts is None:
                tester_coverage.append({
                    "tester": "IDORTester",
                    "status": "skipped",
                    "reason": "account creation failed — add auth.token_a and auth.token_b to config to use pre-existing tokens",
                })
                self.console.print(
                    "[bold yellow]Skipping IDORTester — no test accounts. "
                    "Set auth.token_a in config to use pre-existing tokens.[/bold yellow]"
                )
            else:
                idor_eps = self._filter_endpoints(endpoints, "idor")
                self.console.print(f"[bold green]Running IDORTester…[/] ({len(idor_eps)}/{len(endpoints)} endpoints)")
                try:
                    idor_tester = IDORTester(
                        base_url=self.config.base_url,
                        client=http_client,
                        accounts=accounts,
                        auth_config=self.config.auth,
                        registry=collector.registry,
                        idor_config=self.config.idor,
                    )
                    idor_findings = idor_tester.run(idor_eps)
                    collector.add_findings(idor_findings or [])
                    tester_coverage.append({"tester": "IDORTester", "status": "ran", "findings": len(idor_findings or [])})
                    self.console.print(
                        f"  IDORTester: {len(idor_findings or [])} finding(s)."
                    )
                except Exception as exc:  # noqa: BLE001
                    tester_error_occurred = True
                    tester_coverage.append({"tester": "IDORTester", "status": "error", "reason": str(exc)})
                    self.console.print(
                        f"[bold red]Error in IDORTester:[/] {exc}"
                    )

            # --- InjectionTester (accounts optional) ---------------------------
            # Phase 3.7 — error handling at the tester level (orchestrator does
            # not need to intervene for these cases):
            #   • LLM returns zero valid payloads   → _validate_payloads returns [] → no findings
            #   • More than 30% of payloads blocked → _validate_payloads returns None → endpoint skipped
            #   • All timing probes fail            → _has_timing_anomaly returns False → no finding
            #   • Stored XSS write ok but read fails → _test_stored_xss returns [] if read fails
            injection_eps = self._filter_endpoints(endpoints, "injection")
            self.console.print(f"[bold green]Running InjectionTester…[/] ({len(injection_eps)}/{len(endpoints)} endpoints)")
            try:
                injection_tester = InjectionTester(
                    base_url=self.config.base_url,
                    client=http_client,
                    accounts=accounts,
                    auth_config=self.config.auth,
                    llm_provider=self.llm_provider,
                    injection_config=self.config.injection,
                )
                injection_findings = injection_tester.run(injection_eps)
                collector.add_findings(injection_findings or [])
                tester_coverage.append({"tester": "InjectionTester", "status": "ran", "findings": len(injection_findings or [])})
                self.console.print(
                    f"  InjectionTester: {len(injection_findings or [])} finding(s)."
                )
            except Exception as exc:  # noqa: BLE001
                tester_error_occurred = True
                tester_coverage.append({"tester": "InjectionTester", "status": "error", "reason": str(exc)})
                self.console.print(
                    f"[bold red]Error in InjectionTester:[/] {exc}"
                )

            # Populate no_signal_endpoints: endpoints tested for SQL with no content signal
            sql_finding_endpoints = {f.affected_endpoint.split(" ", 1)[-1] for f in injection_findings or [] if f.category == "injection" and "sql" in f.title.lower()}
            for ep in endpoints:
                if f"{ep.method} {ep.path}" not in sql_finding_endpoints:
                    collector.add_no_signal_endpoint(ep.path)

            # --- BlindSQLTester (runs after InjectionTester on no-signal endpoints) -----------
            # Phase 4.9: all probe failures are handled inside BlindSQLTester per-endpoint
            self.console.print("[bold green]Running BlindSQLTester…[/]")
            try:
                blind_sql_tester = BlindSQLTester(
                    base_url=self.config.base_url,
                    client=http_client,
                    accounts=accounts,
                    auth_config=self.config.auth,
                    no_signal_endpoints=collector.no_signal_endpoints,
                    injection_config=self.config.injection,
                )
                blind_sql_findings = blind_sql_tester.run(endpoints)
                collector.add_findings(blind_sql_findings or [])
                tester_coverage.append({"tester": "BlindSQLTester", "status": "ran", "findings": len(blind_sql_findings or [])})
                self.console.print(
                    f"  BlindSQLTester: {len(blind_sql_findings or [])} finding(s)."
                )
            except Exception as exc:
                tester_error_occurred = True
                tester_coverage.append({"tester": "BlindSQLTester", "status": "error", "reason": str(exc)})
                self.console.print(f"[bold red]Error in BlindSQLTester:[/] {exc}")

            # --- SecondOrderTester (runs after BlindSQLTester) --------------------------------
            # Phase 4.9: write success + ID extraction failure → SecondOrderTester handles internally
            self.console.print("[bold green]Running SecondOrderTester…[/]")
            try:
                second_order_tester = SecondOrderTester(
                    base_url=self.config.base_url,
                    client=http_client,
                    accounts=accounts,
                    auth_config=self.config.auth,
                    llm_provider=self.llm_provider,
                    injection_config=self.config.injection,
                )
                second_order_findings = second_order_tester.run(endpoints)
                collector.add_findings(second_order_findings or [])
                tester_coverage.append({"tester": "SecondOrderTester", "status": "ran", "findings": len(second_order_findings or [])})
                self.console.print(
                    f"  SecondOrderTester: {len(second_order_findings or [])} finding(s)."
                )
            except Exception as exc:
                tester_error_occurred = True
                tester_coverage.append({"tester": "SecondOrderTester", "status": "error", "reason": str(exc)})
                self.console.print(f"[bold red]Error in SecondOrderTester:[/] {exc}")

            # --- DOMXSSTester (optional; runs last; skipped if disabled or Playwright missing) -
            # Phase 4.9: Playwright not installed → DOMXSSTester logs error and returns []
            #            Browser timeout/crash → handled inside _test_endpoint with single retry
            if self.config.dom_xss.enabled:
                self.console.print("[bold green]Running DOMXSSTester…[/]")
                try:
                    dom_xss_tester = DOMXSSTester(
                        base_url=self.config.base_url,
                        client=http_client,
                        accounts=accounts,
                        auth_config=self.config.auth,
                        dom_xss_config=self.config.dom_xss,
                    )
                    dom_xss_findings = dom_xss_tester.run(endpoints)
                    collector.add_findings(dom_xss_findings or [])
                    tester_coverage.append({"tester": "DOMXSSTester", "status": "ran", "findings": len(dom_xss_findings or [])})
                    self.console.print(
                        f"  DOMXSSTester: {len(dom_xss_findings or [])} finding(s)."
                    )
                except Exception as exc:
                    tester_error_occurred = True
                    tester_coverage.append({"tester": "DOMXSSTester", "status": "error", "reason": str(exc)})
                    self.console.print(f"[bold red]Error in DOMXSSTester:[/] {exc}")
            else:
                tester_coverage.append({"tester": "DOMXSSTester", "status": "skipped", "reason": "disabled in config (dom_xss.enabled: false)"})
                self.console.print("[dim]DOMXSSTester: disabled in config, skipping.[/dim]")

            # ── Phase 4: Result Collection ─────────────────────────────────────
            self.console.print("[bold blue]Phase 4:[/] Collecting and organising results …")
            collector.deduplicate()
            collector.assign_ids()
            all_findings = collector.get_grouped_sorted_findings()
            threshold_breached = collector.evaluate_threshold(all_findings, self.config.fail_on)
            tested_endpoints = [
                f"{ep.method} {ep.path}"
                for ep in (endpoint_map.endpoints if endpoint_map else [])
            ]
            self.console.print(
                f"  Total unique findings: {len(all_findings)}."
            )

            # ── Phase 5: Report Generation ─────────────────────────────────────
            self.console.print("[bold blue]Phase 5:[/] Generating report via LLM …")
            report_content = None
            try:
                report_writer = ReportWriter(
                    provider=self.llm_provider,
                    config=self.config,
                )
                report_content = report_writer.write(all_findings)
                self.console.print("[bold green]Report generation complete.[/]")
            except Exception as exc:  # noqa: BLE001
                self.console.print(
                    f"[bold red]Error during report generation:[/] {exc}"
                )

            # ── Phase 6: Export ────────────────────────────────────────────────
            self.console.print("[bold blue]Phase 6:[/] Exporting report …")
            if report_content is not None:
                for fmt in self.config.output_format:
                    fmt_lower = fmt.lower()
                    try:
                        if fmt_lower == "markdown":
                            exporter = MarkdownExporter(output_path=self.config.output_path)
                            path = exporter.export(report_content, all_findings, self.config.base_url, tester_coverage=tester_coverage)
                            report_paths["markdown"] = path
                            self.console.print(f"  Markdown report written to: {path}")
                        elif fmt_lower == "pdf":
                            exporter = PdfExporter(output_path=self.config.output_path)
                            path = exporter.export(report_content, all_findings, self.config.base_url)
                            report_paths["pdf"] = path
                            self.console.print(f"  PDF report written to: {path}")
                        elif fmt_lower == "html":
                            try:
                                html_exporter = HtmlExporter()
                                html_path = html_exporter.export(
                                    report_content,
                                    all_findings,
                                    tested_endpoints,
                                    self.config.output_path,
                                )
                                report_paths["html"] = html_path
                                self.console.print(f"  HTML report written to: {html_path}")
                            except IOError as e:
                                logger.warning(
                                    f"HTML export failed: {e} — skipping HTML output"
                                )
                                self.console.print(
                                    f"[bold yellow]Warning:[/] HTML export failed: {e} — skipping HTML output"
                                )
                        else:
                            self.console.print(
                                f"[yellow]Unknown output format {fmt!r} — skipping.[/yellow]"
                            )
                    except Exception as exc:  # noqa: BLE001
                        self.console.print(
                            f"[bold red]Error exporting {fmt!r} report:[/] {exc}"
                        )
            else:
                self.console.print(
                    "[yellow]Skipping export — no report content available.[/yellow]"
                )

            # ── Phase 7: Cleanup ───────────────────────────────────────────────
            self.console.print("[bold blue]Phase 7:[/] Cleaning up test accounts …")
            if account_manager is not None:
                cleanup_success: bool
                undeleted_resources: list
                cleanup_success, undeleted_resources = account_manager.cleanup(
                    registry=collector.registry
                )
                accounts_cleaned_up = cleanup_success
                if not accounts_cleaned_up:
                    self.console.print(
                        "[bold red]WARNING:[/] Test account cleanup FAILED. "
                        "One or more test accounts may still exist on the target. "
                        "Manual cleanup is required — check the logs above for details."
                    )
                if undeleted_resources:
                    for res in undeleted_resources:
                        logger.warning(
                            "UNDELETED TEST RESOURCE — manual cleanup required: endpoint=%s id=%s",
                            res.delete_endpoint,
                            res.resource_id,
                        )
                    self.console.print(
                        f"[red]WARNING: {len(undeleted_resources)} test resource(s) were not deleted "
                        f"— see log for details.[/red]"
                    )
            else:
                accounts_cleaned_up = True

            # ── Determine final status ─────────────────────────────────────────
            status = "partial" if tester_error_occurred else "completed"

        except Exception as exc:  # noqa: BLE001
            # Catch-all for any unexpected errors outside of individual tester
            # try/except blocks. Attempt cleanup before returning.
            fatal_error = f"Unexpected orchestrator error: {exc}"
            self.console.print(f"[bold red]Fatal:[/] {fatal_error}")
            if account_manager is not None:
                try:
                    accounts_cleaned_up, _ = account_manager.cleanup(registry=None)
                except Exception:  # noqa: BLE001
                    accounts_cleaned_up = False
            status = "failed"
        finally:
            http_client.close()

        # Compose the error field: prefer a fatal error; fall back to the
        # account-creation note so callers always have context.
        error_field = " | ".join(filter(None, [fatal_error, account_creation_note])) or None

        return RunResult(
            status=status,
            findings=all_findings,
            report_paths=report_paths,
            tested_endpoints=tested_endpoints,
            accounts_cleaned_up=accounts_cleaned_up,
            duration_seconds=time.monotonic() - start_time,
            error=error_field,
            threshold_breached=threshold_breached,
            tester_coverage=tester_coverage,
        )
