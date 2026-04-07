"""SecureProbe public API — single entrypoint for a security test run.

Accepts a plain configuration dictionary, validates it via
:class:`~securepro.models.RunConfig` (Pydantic), selects the correct LLM
provider, and delegates orchestration to :class:`~securepro.orchestrator.Orchestrator`.

Typical usage::

    import securepro

    result = securepro.run({
        "base_url": "https://api.example.com",
        "routes": [
            {"path": "/api/users", "method": "GET", "auth_required": True},
        ],
        "output_format": ["markdown", "pdf"],
        "output_path": "./reports",
    })

    print(result.status)
    print(result.findings)
"""

from __future__ import annotations

import logging
import os
import time

from dotenv import load_dotenv

from .models import RunConfig, RunResult, TargetResult
from .llm.claude_provider import ClaudeProvider

logger = logging.getLogger(__name__)


def run(config_dict: dict) -> RunResult:
    """Single public entrypoint for SecureProbe.

    Loads environment variables from a ``.env`` file (if present), validates
    the provided configuration dictionary, instantiates the appropriate LLM
    provider, and drives the full security testing pipeline via
    :class:`~securepro.orchestrator.Orchestrator`.

    All exceptions are caught at this level.  On any unhandled error a
    :class:`~securepro.models.RunResult` with ``status="failed"`` is returned
    rather than propagating the exception to the caller.

    Args:
        config_dict: Configuration dictionary.  Must satisfy the schema
            defined by :class:`~securepro.models.RunConfig`.  Required keys:

            - ``base_url`` (str): The root URL of the target API, e.g.
              ``"https://api.example.com"``.

            Optional keys (see :class:`~securepro.models.RunConfig` for
            defaults):

            - ``routes`` (list[dict]): Explicit route manifest.
            - ``codebase_path`` (str | None): Path to source code for static
              analysis.
            - ``signup_endpoint`` (str): Path used to create test accounts.
            - ``llm_provider`` (str): LLM backend to use (default ``"claude"``).
            - ``output_format`` (list[str]): One or more of ``"markdown"``,
              ``"pdf"`` (default both).
            - ``output_path`` (str): Directory for report output (default
              ``"."``).

    Returns:
        :class:`~securepro.models.RunResult` populated with findings, the
        paths to any exported report files, and run metadata (status, duration,
        etc.).  Never raises — on fatal error returns a ``RunResult`` with
        ``status="failed"`` and the error message in the ``error`` field.
    """
    _start = time.monotonic()
    try:
        load_dotenv()
        config = RunConfig(**config_dict)

        provider_name = config.llm_provider.lower()
        if provider_name == "claude":
            provider = ClaudeProvider(call_interval_s=config.llm_call_interval_ms / 1000)
        else:
            raise ValueError(f"Unknown LLM provider: {provider_name!r}. Supported: 'claude'")

        # Build target list — config.targets is list[dict] after normalisation
        targets = config.targets or [{"base_url": config.base_url, "label": "default"}]

        target_results = []
        all_findings = []

        for target_dict in targets:
            target_result = _run_single_target(config, target_dict, provider)
            target_results.append(target_result)
            all_findings.extend(target_result.findings)

        # Aggregate status across targets
        status = _aggregate_status(target_results)

        # Evaluate threshold across ALL targets combined
        from .result_collector import ResultCollector, SEVERITY_ORDER
        collector = ResultCollector()
        collector.add_findings(all_findings)
        threshold_breached = collector.evaluate_threshold(all_findings, config.fail_on)

        # Write combined reports (use first target's base_url for single-target compat)
        primary_url = targets[0].get("base_url", config.base_url) if targets else config.base_url
        report_paths = _write_reports(config, all_findings, target_results, primary_url)

        # Send notifications
        notifications_sent = _send_notifications(config, RunResult(
            status=status,
            findings=all_findings,
            report_paths=report_paths,
            tested_endpoints=[ep for tr in target_results for ep in tr.tested_endpoints],
            accounts_cleaned_up=all(tr.accounts_cleaned_up for tr in target_results),
            duration_seconds=time.monotonic() - _start,
            threshold_breached=threshold_breached,
            targets=target_results,
        ))

        return RunResult(
            status=status,
            findings=all_findings,
            report_paths=report_paths,
            tested_endpoints=[ep for tr in target_results for ep in tr.tested_endpoints],
            accounts_cleaned_up=all(tr.accounts_cleaned_up for tr in target_results),
            duration_seconds=time.monotonic() - _start,
            threshold_breached=threshold_breached,
            targets=target_results,
            notifications_sent=notifications_sent,
        )

    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
        logger.error("securepro.run: top-level failure — %s", error_msg)
        return RunResult(
            status="failed",
            findings=[],
            report_paths={},
            tested_endpoints=[],
            accounts_cleaned_up=False,
            duration_seconds=time.monotonic() - _start,
            error=error_msg,
        )


def _run_single_target(config: RunConfig, target_dict: dict, provider) -> "TargetResult":
    """Run a full security scan for a single target. Returns a TargetResult."""
    from .models import TargetResult
    from .orchestrator import Orchestrator
    import time as _time

    start = _time.monotonic()
    label = target_dict.get("label", "default")
    base_url = target_dict.get("base_url", config.base_url)

    # Build a per-target RunConfig with target-specific fields overriding global ones
    target_config_dict = config.model_dump()
    target_config_dict["base_url"] = base_url
    target_config_dict["signup_endpoint"] = target_dict.get("signup_endpoint", config.signup_endpoint)
    if target_dict.get("routes"):
        target_config_dict["routes"] = target_dict["routes"]
    if target_dict.get("codebase_path"):
        target_config_dict["codebase_path"] = target_dict["codebase_path"]

    try:
        target_config = RunConfig(**target_config_dict)
        orchestrator = Orchestrator(target_config, provider)
        result = orchestrator.run()

        target_result = TargetResult(
            label=label,
            base_url=base_url,
            status=result.status,
            findings=result.findings,
            tested_endpoints=result.tested_endpoints,
            accounts_cleaned_up=result.accounts_cleaned_up,
            duration_seconds=result.duration_seconds,
            error=result.error,
        )
        target_result.risk_rating = target_result.compute_risk_rating()
        return target_result

    except Exception as exc:
        logger.error("_run_single_target: target %r failed: %s", label, exc)
        target_result = TargetResult(
            label=label,
            base_url=base_url,
            status="failed",
            findings=[],
            tested_endpoints=[],
            accounts_cleaned_up=False,
            duration_seconds=_time.monotonic() - start,
            error=f"{type(exc).__name__}: {exc}",
        )
        return target_result


def _aggregate_status(target_results: list) -> str:
    """Compute overall status from a list of TargetResult objects.

    - All completed/partial → "completed"
    - Mixed (some failed, some succeeded) → "partial"
    - All failed → "failed"
    """
    statuses = {tr.status for tr in target_results}
    if not statuses:
        return "failed"
    if statuses == {"completed"}:
        return "completed"
    if "failed" in statuses and len(statuses) > 1:
        return "partial"
    if statuses == {"failed"}:
        return "failed"
    return "partial"


def _write_reports(config: RunConfig, all_findings: list, target_results: list, primary_url: str) -> dict:
    """Write all configured report formats. Returns dict of format → path."""
    from .exporters.markdown_exporter import MarkdownExporter
    from .exporters.pdf_exporter import PdfExporter
    from .exporters.html_exporter import HtmlExporter
    from .llm.report_writer import ReportWriter
    from .llm.claude_provider import ClaudeProvider
    from .result_collector import ResultCollector

    report_paths: dict = {}

    # Generate report content via LLM
    try:
        provider_name = config.llm_provider.lower()
        provider = ClaudeProvider(call_interval_s=config.llm_call_interval_ms / 1000) if provider_name == "claude" else None
        if provider:
            writer = ReportWriter(provider=provider, config=config)
            report_content = writer.write(all_findings)
        else:
            report_content = None
    except Exception as exc:
        logger.warning("_write_reports: report generation failed: %s", exc)
        report_content = None

    if report_content is None:
        return report_paths

    tested_endpoints = [ep for tr in target_results for ep in tr.tested_endpoints]

    for fmt in config.output_format:
        fmt_lower = fmt.lower()
        try:
            if fmt_lower == "markdown":
                exporter = MarkdownExporter(output_path=config.output_path)
                path = exporter.export(report_content, all_findings, primary_url, target_results)
                report_paths["markdown"] = path
            elif fmt_lower == "pdf":
                exporter = PdfExporter(output_path=config.output_path)
                path = exporter.export(report_content, all_findings, primary_url)
                report_paths["pdf"] = path
            elif fmt_lower == "html":
                exporter = HtmlExporter()
                path = exporter.export(report_content, all_findings, tested_endpoints, config.output_path, target_results)
                report_paths["html"] = path
        except Exception as exc:
            logger.warning("_write_reports: %r export failed: %s", fmt_lower, exc)

    return report_paths


def _send_notifications(config: RunConfig, result: "RunResult") -> list[str]:
    """Dispatch configured notifiers. Returns list of notifier names that succeeded."""
    from .notifiers.slack_notifier import SlackNotifier
    from .notifiers.webhook_notifier import WebhookNotifier
    from .notifiers.gitlab_notifier import GitlabNotifier

    sent: list[str] = []
    if not config.notify:
        return sent

    if config.notify.slack:
        try:
            if SlackNotifier().notify(result, config.notify.slack):
                sent.append("slack")
        except Exception as exc:
            logger.warning("_send_notifications: slack notifier failed: %s", exc)

    if config.notify.webhook:
        try:
            if WebhookNotifier().notify(result, config.notify.webhook):
                sent.append("webhook")
        except Exception as exc:
            logger.warning("_send_notifications: webhook notifier failed: %s", exc)

    if config.notify.gitlab:
        try:
            if GitlabNotifier().notify(result, config.notify.gitlab):
                sent.append("gitlab")
        except Exception as exc:
            logger.warning("_send_notifications: gitlab notifier failed: %s", exc)

    return sent
