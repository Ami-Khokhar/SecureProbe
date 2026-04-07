"""BlindSQLTester — boolean-based blind SQL injection detection.

Runs after InjectionTester on endpoints that had no SQL error content signal.
Uses boolean probe pairs to detect behavioural differences in responses.

Detection logic:
  - Send TRUE payload (e.g. "' AND '1'='1") → should match baseline
  - Send FALSE payload (e.g. "' AND '1'='2") → should differ from baseline
  - Require majority of pairs to confirm (>= len(BOOLEAN_PAIRS)//2 + 1)
  - Finding severity: High
"""

from __future__ import annotations

import logging
import statistics
from dataclasses import dataclass
from typing import TYPE_CHECKING

import httpx

from ..models import Endpoint, Finding, InjectionConfig, ReproductionStep
from ..result_collector import ResultCollector
from .base_tester import BaseTester

logger = logging.getLogger(__name__)

# Each tuple: (true_payload, false_payload)
BOOLEAN_PAIRS: list[tuple[str, str]] = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("' AND 1=1--", "' AND 1=2--"),
    ("1 AND 1=1", "1 AND 1=2"),
    ("' OR 'securepro'='securepro", "' OR 'securepro'='nope"),
]

BODY_LENGTH_TOLERANCE = 50  # bytes


class BlindSQLTester(BaseTester):
    """Tests endpoints for boolean-based blind SQL injection.

    Operates on endpoints that produced no SQL error content signal during
    the InjectionTester phase (i.e. the database is not leaking error messages).
    Uses boolean probe pairs — a TRUE condition payload and a FALSE condition
    payload — to detect whether the application's response changes based on
    injected SQL logic, which is the hallmark of blind SQL injection.

    A finding is only emitted when a majority of boolean pairs confirm the
    behavioural difference, reducing false positives from noisy endpoints.
    """

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts=None,
        auth_config=None,
        no_signal_endpoints: list[str] | None = None,
        injection_config: InjectionConfig | None = None,
    ) -> None:
        """Initialise the BlindSQLTester.

        Args:
            base_url: Root URL of the target application (trailing slash stripped).
            client: Shared :class:`httpx.Client` used for all HTTP requests.
            accounts: Optional list of :class:`~securepro.models.TestAccount`
                objects available for authenticated probing.
            auth_config: Optional auth configuration for pre-existing tokens.
            no_signal_endpoints: Paths of endpoints where InjectionTester found
                no SQL error content signal.  When provided, only these paths are
                tested; when omitted all input-bearing endpoints are tested.
            injection_config: Injection test configuration, including the
                ``blind_sql`` sub-config (``enabled`` flag and ``probe_count``).
        """
        super().__init__(base_url, client, accounts, auth_config=auth_config)
        self.no_signal_endpoints: list[str] = no_signal_endpoints or []
        self.injection_config: InjectionConfig = injection_config or InjectionConfig()

    # ── Baseline measurement ──────────────────────────────────────────────────

    def _measure_baseline(self, endpoint: Endpoint) -> tuple[int, int] | None:
        """Send 3 clean requests and return ``(modal_status_code, avg_body_length)``.

        The method uses GET for GET endpoints and POST with an empty JSON body
        for all other methods, mirroring the pattern established in
        :class:`~securepro.testers.injection_tester.InjectionTester`.

        Args:
            endpoint: The API endpoint to baseline.

        Returns:
            A ``(modal_status_code, avg_body_length)`` tuple on success, where
            body length is measured in bytes.  Returns ``None`` if any of the
            three requests fail.
        """
        method = endpoint.method.upper()
        status_codes: list[int] = []
        body_lengths: list[int] = []

        for _ in range(3):
            if method == "GET":
                response = self._request("GET", self.base_url + endpoint.path)
            else:
                response = self._request(
                    "POST",
                    self.base_url + endpoint.path,
                    json={},
                )

            if response is None:
                return None

            status_codes.append(response.status_code)
            body_lengths.append(len(response.content))

        modal_status = max(set(status_codes), key=status_codes.count)
        avg_body_length = int(sum(body_lengths) / len(body_lengths))

        return (modal_status, avg_body_length)

    # ── Probe dispatch ────────────────────────────────────────────────────────

    def _send_probe(self, endpoint: Endpoint, payload: str) -> list[int] | None:
        """Send ``probe_count`` requests with *payload* and collect body lengths.

        For POST/PUT/PATCH endpoints the payload is sent as ``{"input": payload}``
        in the JSON request body.  For GET endpoints it is appended as the ``q``
        query parameter.

        Args:
            endpoint: The API endpoint to probe.
            payload: The SQL injection payload string to send.

        Returns:
            A list of response body lengths (in bytes) with one entry per
            request, or ``None`` if any individual request returns ``None``
            (e.g. network error or request cap reached).
        """
        method = endpoint.method.upper()
        probe_count: int = self.injection_config.blind_sql.probe_count
        lengths: list[int] = []

        for _ in range(probe_count):
            if method == "GET":
                response = self._request(
                    "GET",
                    self.base_url + endpoint.path,
                    params={"q": payload},
                )
            else:
                response = self._request(
                    "POST",
                    self.base_url + endpoint.path,
                    json={"input": payload},
                )

            if response is None:
                return None

            lengths.append(len(response.content))

        return lengths

    # ── Pair evaluation ───────────────────────────────────────────────────────

    def _evaluate_pair(
        self,
        true_lengths: list[int],
        false_lengths: list[int],
        baseline_length: int,
    ) -> bool:
        """Evaluate one boolean pair's response lengths against the baseline.

        Conditions for a vulnerable result:
        1. TRUE responses must match the baseline within ``BODY_LENGTH_TOLERANCE``
           bytes: ``abs(median(true_lengths) - baseline_length) <= BODY_LENGTH_TOLERANCE``
        2. FALSE responses must consistently differ from the baseline by more than
           ``BODY_LENGTH_TOLERANCE`` bytes: ``abs(median(false_lengths) - baseline_length) > BODY_LENGTH_TOLERANCE``
        3. Within-group spread must be low (``max - min <= 200`` bytes).  If
           either group is noisy the result is unreliable and ``False`` is returned.

        Args:
            true_lengths: Body lengths collected for the TRUE-condition payload.
            false_lengths: Body lengths collected for the FALSE-condition payload.
            baseline_length: Average body length from the clean baseline measurement.

        Returns:
            ``True`` when both conditions hold and neither group is too noisy;
            ``False`` otherwise.
        """
        # Noise guard: discard the pair if within-group spread is too high.
        if (max(true_lengths) - min(true_lengths)) > 200:
            return False
        if (max(false_lengths) - min(false_lengths)) > 200:
            return False

        true_median = statistics.median(true_lengths)
        false_median = statistics.median(false_lengths)

        true_matches_baseline = abs(true_median - baseline_length) <= BODY_LENGTH_TOLERANCE
        false_differs_from_baseline = abs(false_median - baseline_length) > BODY_LENGTH_TOLERANCE

        return true_matches_baseline and false_differs_from_baseline

    # ── Vulnerability decision ────────────────────────────────────────────────

    def _is_vulnerable(
        self,
        endpoint: Endpoint,
        baseline: tuple[int, int],
    ) -> bool:
        """Probe *endpoint* with every boolean pair and apply the majority vote.

        For each pair in ``BOOLEAN_PAIRS``:
        - Send ``probe_count`` TRUE-payload requests.
        - Send ``probe_count`` FALSE-payload requests.
        - If either set of requests fails entirely, the pair is skipped.
        - Call :meth:`_evaluate_pair` and count as a confirmation on ``True``.

        The endpoint is declared vulnerable only when the number of confirming
        pairs reaches the majority threshold:
        ``confirmations >= len(BOOLEAN_PAIRS) // 2 + 1``.

        Args:
            endpoint: The API endpoint under test.
            baseline: ``(modal_status_code, avg_body_length)`` from
                :meth:`_measure_baseline`.

        Returns:
            ``True`` if the majority of boolean pairs confirm boolean-based
            blind SQL injection; ``False`` otherwise.
        """
        _, baseline_length = baseline
        required_confirmations = len(BOOLEAN_PAIRS) // 2 + 1
        confirmations = 0

        for true_payload, false_payload in BOOLEAN_PAIRS:
            true_lengths = self._send_probe(endpoint, true_payload)
            if true_lengths is None:
                logger.debug(
                    "BlindSQLTester: TRUE probe failed for %s with payload %r, skipping pair.",
                    endpoint.path, true_payload,
                )
                continue

            false_lengths = self._send_probe(endpoint, false_payload)
            if false_lengths is None:
                logger.debug(
                    "BlindSQLTester: FALSE probe failed for %s with payload %r, skipping pair.",
                    endpoint.path, false_payload,
                )
                continue

            if self._evaluate_pair(true_lengths, false_lengths, baseline_length):
                confirmations += 1
                logger.debug(
                    "BlindSQLTester: pair (%r / %r) confirmed on %s (%d/%d).",
                    true_payload, false_payload, endpoint.path,
                    confirmations, required_confirmations,
                )

        return confirmations >= required_confirmations

    # ── Entry point ───────────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Test endpoints with no SQL error signal for boolean-based blind SQL injection.

        Only endpoints listed in ``no_signal_endpoints`` are tested by default.
        When ``no_signal_endpoints`` is empty all input-bearing endpoints (POST,
        PUT, PATCH, GET) are included as targets.

        The entire run is skipped when ``injection_config.blind_sql.enabled``
        is ``False``.

        Args:
            endpoints: Full list of discovered/configured API endpoints.

        Returns:
            A list of :class:`~securepro.models.Finding` objects, one per
            confirmed vulnerable endpoint.
        """
        findings: list[Finding] = []

        config = self.injection_config
        if not config.blind_sql.enabled:
            logger.debug("BlindSQLTester: disabled in config, skipping.")
            return []

        # Filter to only endpoints with no SQL content signal from InjectionTester.
        if self.no_signal_endpoints:
            targets = [ep for ep in endpoints if ep.path in self.no_signal_endpoints]
        else:
            # If no_signal_endpoints not provided, test all input-bearing endpoints.
            targets = [ep for ep in endpoints if ep.method.upper() in ("POST", "PUT", "PATCH", "GET")]

        for endpoint in targets:
            try:
                baseline = self._measure_baseline(endpoint)
                if baseline is None:
                    logger.debug(
                        "BlindSQLTester: could not measure baseline for %s, skipping",
                        endpoint.path,
                    )
                    continue

                if self._is_vulnerable(endpoint, baseline):
                    finding = Finding(
                        title="Boolean-Based Blind SQL Injection",
                        severity="high",
                        category="injection",
                        affected_endpoint=f"{endpoint.method} {endpoint.path}",
                        description=(
                            f"The endpoint {endpoint.path} appears vulnerable to boolean-based blind SQL injection. "
                            "TRUE conditions returned responses matching the baseline, while FALSE conditions "
                            "returned consistently different responses, indicating that SQL logic is being evaluated."
                        ),
                        reproduction=ReproductionStep(
                            method=endpoint.method,
                            url=self.base_url + endpoint.path,
                            headers={"Content-Type": "application/json"},
                            body={"input": "' AND '1'='1 vs ' AND '1'='2"},
                            expected_result="Identical responses for both payloads (parameterised queries)",
                            actual_result="Distinct response sizes: TRUE payload matches baseline, FALSE payload differs",
                        ),
                        recommendation=(
                            "Use parameterised queries or prepared statements. "
                            "Never concatenate user input directly into SQL queries."
                        ),
                    )
                    findings.append(finding)

            except Exception as exc:
                logger.warning(
                    "BlindSQLTester: error testing %s: %s",
                    endpoint.path, exc,
                )

        return findings
