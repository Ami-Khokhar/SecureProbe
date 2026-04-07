"""CLI entry point for SecureProbe."""

from __future__ import annotations

import sys
from typing import Any

import click

from .config_loader import ConfigLoader
from . import agent

# Severity ordering used for threshold comparisons.
_SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _threshold_breached(result: Any, fail_on: str | None) -> bool:
    """Return ``True`` if any finding meets or exceeds *fail_on* severity.

    Args:
        result: A :class:`~securepro.models.RunResult` instance.
        fail_on: Minimum severity string that triggers a non-zero exit, or
            ``None`` to disable threshold checking.

    Returns:
        ``True`` when the threshold is breached; ``False`` otherwise.
    """
    if fail_on is None:
        return False

    threshold = _SEVERITY_ORDER.get(fail_on, 0)
    for finding in result.findings:
        if _SEVERITY_ORDER.get(finding.severity, 0) >= threshold:
            return True
    return False


@click.command()
@click.option(
    "--config",
    "config_path",
    required=True,
    type=click.Path(exists=True),
    help="Path to securepro.yml",
)
@click.option(
    "--base-url",
    default=None,
    help="Override base_url from config",
)
@click.option(
    "--fail-on",
    "fail_on",
    default=None,
    type=click.Choice(["critical", "high", "medium", "low"]),
    help="Exit 1 if any finding >= this severity",
)
@click.option(
    "--output-path",
    default=None,
    type=click.Path(),
    help="Override output_path from config",
)
@click.option(
    "--output-format",
    "output_format",
    default=None,
    help="Comma-separated list: markdown,pdf,html",
)
@click.option(
    "--quiet",
    is_flag=True,
    default=False,
    help="Suppress output except exit code",
)
@click.option(
    "--delay-ms",
    "delay_ms",
    default=None,
    type=int,
    help="Minimum milliseconds between HTTP requests (default: 200). Reduce for local/dev targets.",
)
def main(
    config_path: str,
    base_url: str | None,
    fail_on: str | None,
    output_path: str | None,
    output_format: str | None,
    quiet: bool,
    delay_ms: int | None,
) -> None:
    """Run SecureProbe against a target API defined in CONFIG.

    Reads the YAML configuration file, applies any command-line overrides,
    executes the full security testing pipeline, and exits with an appropriate
    status code.

    Exit codes:
      0  — scan completed with no threshold breach
      1  — scan completed but ``--fail-on`` threshold was breached
      2  — configuration error or unhandled runtime error
    """
    # ── 1. Build overrides dict (only non-None values) ────────────────────────
    overrides: dict[str, Any] = {}

    if base_url is not None:
        overrides["base_url"] = base_url

    if fail_on is not None:
        overrides["fail_on"] = fail_on

    if output_path is not None:
        overrides["output_path"] = output_path

    if output_format is not None:
        # Parse comma-separated format string into a list, stripping whitespace.
        overrides["output_format"] = [
            fmt.strip() for fmt in output_format.split(",") if fmt.strip()
        ]

    # ── 2. Load and validate configuration ────────────────────────────────────
    config = ConfigLoader.load(config_path, overrides)

    # ── 2.5 Apply request delay override ──────────────────────────────────────
    if delay_ms is not None:
        import os
        os.environ["SECUREPRO_REQUEST_DELAY_MS"] = str(delay_ms)

    # ── 3. Run the agent ──────────────────────────────────────────────────────
    try:
        result = agent.run(config.model_dump())
    except Exception as exc:  # noqa: BLE001
        if not quiet:
            print(f"securepro: run failed — {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)

    # ── 4. Handle results ─────────────────────────────────────────────────────
    if result.status == "failed":
        if not quiet:
            error_detail = result.error or "unknown error"
            print(f"securepro: run failed — {error_detail}", file=sys.stderr)
        sys.exit(2)

    # Determine whether the fail_on threshold was breached.
    # Use the effective fail_on from the loaded config (may have been overridden).
    breached = _threshold_breached(result, config.fail_on)

    if not quiet:
        finding_count = len(result.findings)
        print(f"Status      : {result.status}")
        print(f"Findings    : {finding_count}")
        print(f"Duration    : {result.duration_seconds:.1f}s")
        print(f"Endpoints   : {len(result.tested_endpoints)} tested")
        if result.report_paths:
            print("Reports     :")
            for fmt, path in result.report_paths.items():
                print(f"  {fmt}: {path}")
        if breached:
            print(
                f"Threshold   : BREACHED — findings at or above '{config.fail_on}' severity found",
                file=sys.stderr,
            )

    if breached:
        sys.exit(1)

    sys.exit(0)
