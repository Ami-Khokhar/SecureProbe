"""ResultCollector — aggregates and deduplicates Finding objects from tester modules.

Provides a central collection point that tester modules push findings into
during a run. The Orchestrator retrieves the final, deduplicated, ID-assigned,
and severity-sorted list once all testers have completed.
"""

from __future__ import annotations

import dataclasses
import uuid
from typing import Literal

from .models import Finding, TrackedResource


class ResourceRegistry:
    """Tracks resources created during test runs for cross-reference and cleanup.

    The IDOR tester registers each resource it creates so that:
    1. The orchestrator can pass the registry to the injection tester (avoiding duplicate creation).
    2. The account manager can clean up any resources not deleted by the IDOR tester.
    3. Undeleted resources are flagged in the report for manual removal.
    """

    def __init__(self) -> None:
        self._resources: list[TrackedResource] = []

    def register(self, resource: TrackedResource) -> None:
        """Append a TrackedResource to the registry."""
        self._resources.append(resource)

    def get_by_owner(self, owner: str) -> list[TrackedResource]:
        """Return all resources created by *owner* ('user_a' or 'user_b')."""
        return [r for r in self._resources if r.created_by == owner]

    def mark_deleted(self, resource_id: str) -> None:
        """Set deleted=True on the resource with the given resource_id."""
        for resource in self._resources:
            if resource.resource_id == resource_id:
                resource.deleted = True
                return

    def undeleted(self) -> list[TrackedResource]:
        """Return all resources where deleted is False."""
        return [r for r in self._resources if not r.deleted]

    @property
    def all_resources(self) -> list[TrackedResource]:
        """All registered resources."""
        return list(self._resources)


# Canonical severity order from most to least severe.
_SEVERITY_ORDER: list[str] = ["critical", "high", "medium", "low", "info"]

# Public severity order from least to most severe (used for threshold evaluation).
SEVERITY_ORDER: list[str] = ["info", "low", "medium", "high", "critical"]


class ResultCollector:
    """Accumulates, deduplicates, and organises Finding objects from all tester modules.

    Usage::

        collector = ResultCollector()
        collector.add_findings(misconfig_tester.run(endpoints))
        collector.add_findings(auth_tester.run(endpoints))
        collector.deduplicate()
        collector.assign_ids()
        sorted_findings = collector.get_sorted_findings()
    """

    def __init__(self) -> None:
        self._findings: list[Finding] = []
        self._severity_order: list[str] = _SEVERITY_ORDER
        self.registry: ResourceRegistry = ResourceRegistry()
        self.no_signal_endpoints: list[str] = []

    # ── Public mutators ───────────────────────────────────────────────────────

    def add_no_signal_endpoint(self, endpoint_path: str) -> None:
        """Record an endpoint that had no SQL injection content signal.

        Called by InjectionTester for endpoints where SQL injection content
        signals were absent. BlindSQLTester uses this list to know which
        endpoints to test with boolean-based probing.
        """
        if endpoint_path not in self.no_signal_endpoints:
            self.no_signal_endpoints.append(endpoint_path)

    def add_findings(self, findings: list[Finding]) -> None:
        """Add findings from a tester module, then deduplicate the collection.

        Deduplication is run after each batch is merged so the internal list is
        always in a consistent, deduplicated state.

        Args:
            findings: List of :class:`~securepro.models.Finding` objects
                produced by a single tester run.
        """
        self._findings.extend(findings)
        self.deduplicate()

    def deduplicate(self) -> None:
        """Remove duplicate findings in-place.

        Two findings are considered duplicates when they share the same
        ``affected_endpoint`` **and** the same ``title`` (both comparisons are
        case-insensitive).  When duplicates are found, the entry with the
        higher severity is retained; if severities are equal the first
        occurrence is kept.

        The internal ``_findings`` list is replaced with the deduplicated
        result while preserving insertion order for the surviving entries.
        """
        # Maps (normalised_endpoint, normalised_title) → best Finding so far.
        seen: dict[tuple[str, str], Finding] = {}

        for finding in self._findings:
            key = (
                finding.affected_endpoint.strip().lower(),
                finding.title.strip().lower(),
            )
            if key not in seen:
                seen[key] = finding
            else:
                # Keep the finding with the higher (lower index) severity.
                existing = seen[key]
                existing_rank = self._severity_rank(existing.severity)
                new_rank = self._severity_rank(finding.severity)
                if new_rank < existing_rank:
                    seen[key] = finding

        self._findings = list(seen.values())

    def assign_ids(self) -> None:
        """Ensure every finding in the collection has a unique UUID ``id``.

        Findings that already have a non-empty ``id`` are left unchanged.
        Findings with an empty or missing ``id`` receive a freshly generated
        UUID4 string.
        """
        for finding in self._findings:
            if not finding.id:
                finding.id = str(uuid.uuid4())

    # ── Public accessors ──────────────────────────────────────────────────────

    def get_grouped_sorted_findings(self) -> list[Finding]:
        """Return findings grouped by (title, category), then sorted Critical → Info.

        Findings that share the same title and category (case-insensitive) across
        different endpoints are merged into a single Finding whose
        ``affected_endpoint`` lists every affected endpoint.  This collapses
        the common pattern of per-endpoint header findings (e.g. "Missing HSTS
        Header" repeated 12 times) into one actionable entry.

        Within each group the highest severity is kept; the first occurrence's
        reproduction step is used verbatim.

        Returns:
            A new list of findings — at most one entry per (title, category) —
            sorted from Critical down to Info.
        """
        groups: dict[tuple[str, str], list[Finding]] = {}
        for finding in self._findings:
            key = (finding.title.strip().lower(), finding.category.strip().lower())
            groups.setdefault(key, []).append(finding)

        merged: list[Finding] = []
        for group in groups.values():
            if len(group) == 1:
                merged.append(group[0])
                continue

            # Pick highest severity across the group.
            best = min(group, key=lambda f: self._severity_rank(f.severity))

            # Collect all unique endpoint strings, preserving insertion order.
            seen_eps: dict[str, None] = {}
            for f in group:
                seen_eps[f.affected_endpoint] = None
            endpoints = list(seen_eps.keys())
            ep_summary = (
                f"{len(endpoints)} endpoints: "
                + ", ".join(endpoints)
            )

            merged_finding = dataclasses.replace(best, affected_endpoint=ep_summary)
            merged.append(merged_finding)

        return sorted(merged, key=lambda f: self._severity_rank(f.severity))

    def get_sorted_findings(self) -> list[Finding]:
        """Return a copy of all findings sorted from Critical down to Info.

        Within the same severity level, findings are returned in insertion order
        (i.e. stable sort).

        Returns:
            A new list containing all findings ordered by descending severity.
        """
        return sorted(
            self._findings,
            key=lambda f: self._severity_rank(f.severity),
        )

    def get_findings_by_severity(self) -> dict[str, list[Finding]]:
        """Return all findings grouped by their severity level.

        All five severity levels are always present as keys (even if the
        corresponding list is empty) so callers can iterate without key-error
        guards.

        Returns:
            An ordered dict keyed by severity label (``"critical"``,
            ``"high"``, ``"medium"``, ``"low"``, ``"info"``), each mapping to
            the list of findings at that level in insertion order.
        """
        result: dict[str, list[Finding]] = {s: [] for s in self._severity_order}
        for finding in self._findings:
            bucket = finding.severity.lower()
            if bucket in result:
                result[bucket].append(finding)
        return result

    # ── Property ──────────────────────────────────────────────────────────────

    @property
    def findings(self) -> list[Finding]:
        """The current (unsorted) list of findings held by this collector."""
        return self._findings

    def evaluate_threshold(self, findings: list[Finding], fail_on: str | None) -> bool:
        """Return True if any finding severity is >= fail_on level.

        Returns False when fail_on is None or when all findings are below the threshold.

        Args:
            findings: List of :class:`~securepro.models.Finding` objects to evaluate.
            fail_on:  Minimum severity label that should trigger a threshold breach,
                      or ``None`` to disable threshold evaluation entirely.

        Returns:
            ``True`` if at least one finding meets or exceeds *fail_on*;
            ``False`` otherwise.
        """
        if fail_on is None:
            return False
        threshold_index = SEVERITY_ORDER.index(fail_on)
        for finding in findings:
            if SEVERITY_ORDER.index(finding.severity) >= threshold_index:
                return True
        return False

    def to_target_result(self, label: str, base_url: str, status: str,
                         tested_endpoints: list[str], accounts_cleaned_up: bool,
                         duration_seconds: float, error: str | None = None):
        """Build a TargetResult from this collector's current state.

        Returns a TargetResult dataclass populated with findings from this
        collector, computing the risk_rating automatically.
        """
        from .models import TargetResult
        findings = self.get_sorted_findings()
        result = TargetResult(
            label=label,
            base_url=base_url,
            status=status,
            findings=findings,
            tested_endpoints=tested_endpoints,
            accounts_cleaned_up=accounts_cleaned_up,
            duration_seconds=duration_seconds,
            error=error,
        )
        result.risk_rating = result.compute_risk_rating()
        return result

    # ── Private helpers ───────────────────────────────────────────────────────

    def _severity_rank(self, severity: str) -> int:
        """Return the numeric rank for *severity* (lower = more severe).

        Args:
            severity: A severity label string (case-insensitive).

        Returns:
            Integer rank in ``[0, len(_severity_order)]``.  Unknown severities
            are placed after all known ones.
        """
        try:
            return self._severity_order.index(severity.lower())
        except ValueError:
            # Unknown severity — place after all known levels.
            return len(self._severity_order)
