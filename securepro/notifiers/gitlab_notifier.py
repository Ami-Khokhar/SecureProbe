"""GitLab MR comment and issue-creation notifier for SecureProbe."""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING

import httpx

from .base_notifier import BaseNotifier

if TYPE_CHECKING:
    from ..models import RunResult, GitlabConfig

logger = logging.getLogger(__name__)

# Severity ordering for create_issues_for threshold comparison
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class GitlabNotifier(BaseNotifier):
    """Posts scan results as a GitLab MR comment and optionally creates issues.

    Config values fall back to CI environment variables when empty:
      - ``token``      → ``$GITLAB_TOKEN``
      - ``project_id`` → ``$CI_PROJECT_ID``
      - ``mr_iid``     → ``$CI_MERGE_REQUEST_IID``
    """

    def notify(self, result: "RunResult", config: "GitlabConfig") -> bool:
        """Post findings to GitLab as an MR note and (optionally) create issues.

        Args:
            result: The RunResult from the completed scan.
            config: GitlabConfig with token, project_id, trigger list, etc.

        Returns:
            True if at least the MR comment succeeded; False otherwise.
        """
        if not self._should_fire(result, config.on):
            logger.debug("GitlabNotifier: not firing — run outcome not in trigger list %s", config.on)
            return False

        token = config.token or os.getenv("GITLAB_TOKEN", "")
        project_id = str(config.project_id or os.getenv("CI_PROJECT_ID", ""))
        mr_iid = str(config.mr_iid or os.getenv("CI_MERGE_REQUEST_IID", ""))
        gitlab_url = config.gitlab_url.rstrip("/")

        if not token:
            logger.warning("GitlabNotifier: no token available (set GITLAB_TOKEN or config.notify.gitlab.token).")
            return False

        if not project_id:
            logger.warning("GitlabNotifier: no project_id available (set CI_PROJECT_ID or config.notify.gitlab.project_id).")
            return False

        headers = {"PRIVATE-TOKEN": token, "Content-Type": "application/json"}
        success = False

        # Post MR comment if we have an MR IID
        if mr_iid:
            comment_body = self._build_mr_comment(result)
            try:
                url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
                resp = httpx.post(
                    url,
                    json={"body": comment_body},
                    headers=headers,
                    timeout=15.0,
                )
                if resp.status_code < 300:
                    logger.info("GitlabNotifier: MR comment posted successfully.")
                    success = True
                else:
                    logger.warning(
                        "GitlabNotifier: MR comment failed (HTTP %d): %s",
                        resp.status_code, resp.text[:200],
                    )
            except Exception as exc:
                logger.warning("GitlabNotifier: MR comment failed: %s", exc)
        else:
            logger.info("GitlabNotifier: no MR IID — skipping MR comment.")

        # Create issues for findings above threshold
        if config.create_issues_for:
            issues_created = self._create_issues(
                result, config.create_issues_for, gitlab_url, project_id, headers,
            )
            if issues_created > 0:
                logger.info("GitlabNotifier: created %d GitLab issue(s).", issues_created)
                success = True

        return success

    def _build_mr_comment(self, result: "RunResult") -> str:
        """Build a markdown-formatted MR comment summarising scan results."""
        findings = result.findings or []
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = getattr(f, "severity", "info").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

        threshold_icon = "🚨" if getattr(result, "threshold_breached", False) else "✅"
        status_line = f"{threshold_icon} **SecureProbe Scan Complete** — status: `{result.status}`"
        if getattr(result, "threshold_breached", False):
            status_line += " — **threshold breached**"

        lines = [
            status_line,
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| Critical | {severity_counts['critical']} |",
            f"| High | {severity_counts['high']} |",
            f"| Medium | {severity_counts['medium']} |",
            f"| Low | {severity_counts['low']} |",
            f"| Info | {severity_counts['info']} |",
            "",
            f"**Duration:** {result.duration_seconds:.1f}s | "
            f"**Endpoints tested:** {len(result.tested_endpoints)}",
        ]

        # Top findings (max 5)
        if findings:
            lines.append("")
            lines.append("### Top Findings")
            lines.append("")
            for f in findings[:5]:
                sev = getattr(f, "severity", "info").upper()
                title = getattr(f, "title", "Untitled")
                endpoint = getattr(f, "affected_endpoint", "")
                lines.append(f"- **[{sev}]** {title} — `{endpoint}`")

            remaining = len(findings) - 5
            if remaining > 0:
                lines.append(f"- _… and {remaining} more finding(s)_")

        # Multi-target breakdown
        targets = getattr(result, "targets", [])
        if len(targets) > 1:
            lines.append("")
            lines.append("### Per-Target Summary")
            lines.append("")
            lines.append("| Target | Risk | Findings |")
            lines.append("|--------|------|----------|")
            for t in targets:
                label = getattr(t, "label", "unknown") if not isinstance(t, dict) else t.get("label", "unknown")
                risk = getattr(t, "risk_rating", "info") if not isinstance(t, dict) else t.get("risk_rating", "info")
                t_findings = getattr(t, "findings", []) if not isinstance(t, dict) else t.get("findings", [])
                lines.append(f"| {label} | {risk.upper()} | {len(t_findings)} |")

        lines.append("")
        lines.append("---")
        lines.append("_Generated by [SecureProbe](https://gitlab.com) — AI-powered security scanner_")

        return "\n".join(lines)

    def _create_issues(
        self,
        result: "RunResult",
        min_severity: str,
        gitlab_url: str,
        project_id: str,
        headers: dict,
    ) -> int:
        """Create GitLab issues for findings at or above the given severity."""
        threshold = _SEVERITY_ORDER.get(min_severity.lower(), 3)
        created = 0

        for finding in (result.findings or []):
            sev = getattr(finding, "severity", "info").lower()
            if _SEVERITY_ORDER.get(sev, 0) < threshold:
                continue

            title = f"[SecureProbe] [{sev.upper()}] {getattr(finding, 'title', 'Security Finding')}"
            description = (
                f"**Severity:** {sev.upper()}\n"
                f"**Category:** {getattr(finding, 'category', 'unknown')}\n"
                f"**Endpoint:** `{getattr(finding, 'affected_endpoint', 'N/A')}`\n\n"
                f"## Description\n\n{getattr(finding, 'description', '')}\n\n"
                f"## Recommendation\n\n{getattr(finding, 'recommendation', '')}\n\n"
                f"---\n_Auto-created by SecureProbe security scanner_"
            )

            try:
                url = f"{gitlab_url}/api/v4/projects/{project_id}/issues"
                resp = httpx.post(
                    url,
                    json={
                        "title": title[:255],
                        "description": description,
                        "labels": f"security,securepro,{sev}",
                    },
                    headers=headers,
                    timeout=15.0,
                )
                if resp.status_code < 300:
                    created += 1
                else:
                    logger.warning(
                        "GitlabNotifier: issue creation failed (HTTP %d): %s",
                        resp.status_code, resp.text[:200],
                    )
            except Exception as exc:
                logger.warning("GitlabNotifier: issue creation failed: %s", exc)

        return created
