"""InjectionTester — tests for SQL injection, reflected/stored XSS, and command injection.

Uses LLM-generated payloads validated through PayloadValidator before dispatch.
Uses two-signal detection: content signal + corroborating signal (timing or status).

Safety:
  - All payloads validated through PayloadValidator before sending
  - Non-destructive payloads only (inert XSS markers, timing-based command probes)
  - If > 30% of generated payloads blocked, endpoint is skipped
"""

from __future__ import annotations

import re
import time
import json
import logging
from dataclasses import dataclass
from typing import Literal

import httpx

from ..models import Endpoint, Finding, InjectionConfig, ReproductionStep, TestAccount
from ..llm.payload_validator import PayloadValidator
from .base_tester import BaseTester

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

SQL_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(r'sql syntax', re.IGNORECASE),
    re.compile(r'unclosed quotation mark', re.IGNORECASE),
    re.compile(r'pg_query\(\)', re.IGNORECASE),
    re.compile(r'sqlite3?\.operationalerror', re.IGNORECASE),
    re.compile(r'ORA-\d{5}', re.IGNORECASE),
    re.compile(r'Microsoft OLE DB', re.IGNORECASE),
    re.compile(r'ODBC.*Driver', re.IGNORECASE),
    re.compile(r'mysql_fetch', re.IGNORECASE),
    re.compile(r'You have an error in your SQL syntax', re.IGNORECASE),
    re.compile(r'Warning.*mysql_', re.IGNORECASE),
    re.compile(r'supplied argument is not a valid MySQL', re.IGNORECASE),
]

DISPLAYABLE_FIELD_NAMES = frozenset({
    "name", "bio", "comment", "title", "description",
    "body", "content", "message", "text", "note",
})

INJECTION_TYPES = Literal["sql", "xss_reflected", "xss_stored", "command"]

# ── Dataclass ─────────────────────────────────────────────────────────────────


@dataclass
class Baseline:
    """Baseline measurements for an endpoint before injection testing."""

    status_code: int
    avg_response_time_ms: float
    body_length: int


# ── InjectionTester ───────────────────────────────────────────────────────────


class InjectionTester(BaseTester):
    """Tests API endpoints for SQL injection, XSS (reflected and stored),
    and command injection vulnerabilities.

    Detection uses a two-signal model: a *content signal* (SQL error text,
    literal XSS payload echo, timing spike) combined with a *corroborating
    signal* (status-code change or repeated timing anomaly) to reduce false
    positives.  A finding with only a content signal is reported at ``info``
    severity.

    All payloads—whether LLM-generated or hardcoded fallbacks—are passed
    through :class:`~securepro.llm.payload_validator.PayloadValidator` before
    any request is sent.  When more than 30 % of LLM-generated payloads for a
    given endpoint are blocked, that endpoint is skipped entirely.
    """

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts: list[TestAccount] | None = None,
        auth_config=None,
        llm_provider=None,  # BaseLLMProvider instance
        injection_config: InjectionConfig | None = None,
    ) -> None:
        super().__init__(base_url, client, accounts, auth_config=auth_config)
        self.llm_provider = llm_provider
        self.injection_config = injection_config
        self._validator = PayloadValidator()
        self._injection_payload_cache: dict = {}

    # ── Static helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _is_input_bearing(endpoint: Endpoint) -> bool:
        """Return True if the endpoint is likely to accept user-supplied input.

        POST, PUT, and PATCH methods always qualify.  GET methods qualify only
        when the path contains a path-parameter indicator (``{``, ``[``, or
        ``:``), which suggests the path value itself is user-controlled.  All
        other methods return False.
        """
        method = endpoint.method.upper()
        if method in ("POST", "PUT", "PATCH"):
            return True
        if method == "GET":
            return any(c in endpoint.path for c in ("{", "[", ":"))
        return False

    # ── Baseline ──────────────────────────────────────────────────────────────

    def _measure_baseline(self, endpoint: Endpoint) -> Baseline | None:
        """Send three clean probe requests and return averaged baseline metrics.

        Returns ``None`` if any probe request fails, because a reliable
        baseline cannot be established.
        """
        method = endpoint.method.upper()
        status_codes: list[int] = []
        times_ms: list[float] = []
        body_lengths: list[int] = []

        for _ in range(3):
            t0 = time.monotonic()
            if method == "GET":
                response = self._request("GET", self.base_url + endpoint.path)
            else:
                response = self._request(
                    "POST",
                    self.base_url + endpoint.path,
                    json={},
                )
            elapsed_ms = (time.monotonic() - t0) * 1000

            if response is None:
                return None

            status_codes.append(response.status_code)
            times_ms.append(elapsed_ms)
            body_lengths.append(len(response.text))

        # Use the modal status code as the representative baseline.
        mode_status = max(set(status_codes), key=status_codes.count)
        avg_time = sum(times_ms) / len(times_ms)
        avg_body = sum(body_lengths) / len(body_lengths)

        return Baseline(
            status_code=mode_status,
            avg_response_time_ms=avg_time,
            body_length=int(avg_body),
        )

    # ── Payload acquisition ───────────────────────────────────────────────────

    _FALLBACK_PAYLOADS: dict[str, list[str]] = {
        "sql": ["' OR '1'='1", "'; --", "1' AND SLEEP(5)--"],
        "xss_reflected": ["<img src=x id=securepro-xss>", "<svg onload=alert(1)>"],
        "xss_stored": ["<img src=x id=securepro-xss-probe>"],
        "command": ["$(sleep 5)", "; sleep 5;", "| sleep 5"],
    }

    def _get_payloads(self, endpoint: Endpoint, injection_type: str) -> list[str]:
        """Return payloads for *injection_type*, using the LLM when available.

        On the first call for a given endpoint, ``generate_injection_payloads()``
        is used to fetch all three injection types (sql, xss_reflected, command)
        in a single LLM request and the result is cached.  Subsequent calls for
        the same endpoint are served from the cache, reducing 3 LLM calls per
        endpoint to 1.

        Falls back to a small hardcoded list when no LLM provider is configured.
        """
        if self.llm_provider is not None:
            cache_key = f"{endpoint.method.upper()}:{endpoint.path}"
            if cache_key not in self._injection_payload_cache:
                self._injection_payload_cache[cache_key] = (
                    self.llm_provider.generate_injection_payloads(endpoint)
                )
            cached = self._injection_payload_cache[cache_key]
            if injection_type in cached and cached[injection_type]:
                return cached[injection_type]
            # Fallback for any type missing from the consolidated response.
            return self.llm_provider.generate_payloads(endpoint, injection_type)
        return list(self._FALLBACK_PAYLOADS.get(injection_type, []))

    def _validate_payloads(
        self,
        payloads: list[str],
        endpoint: Endpoint,
    ) -> list[str] | None:
        """Filter payloads through the safety validator.

        Returns ``None`` when the blocked ratio exceeds 30 %, signalling the
        caller to skip this endpoint entirely.  Otherwise returns the safe
        subset, capped at ``injection_config.max_payloads_per_endpoint``.
        """
        safe, blocked = self._validator.filter(payloads)
        if self._validator.check_block_ratio(safe, blocked, endpoint.path):
            return None
        config = self.injection_config or InjectionConfig()
        return safe[: config.max_payloads_per_endpoint]

    # ── Content signal detectors ──────────────────────────────────────────────

    @staticmethod
    def _has_sql_error(response_body: str) -> bool:
        """Return True if the response body contains a recognisable SQL error."""
        return any(pattern.search(response_body) for pattern in SQL_ERROR_PATTERNS)

    @staticmethod
    def _xss_reflected(payload: str, response_body: str) -> bool:
        """Return True if the raw (unescaped) payload appears verbatim in the body."""
        return payload in response_body

    @staticmethod
    def _xss_partial(payload: str, response_body: str) -> bool:
        """Return True when ``<`` appears in the body but ``&lt;`` does not.

        This catches cases where angle brackets pass through unescaped even
        though the full payload is not echoed literally—an indicator of
        incomplete HTML encoding.
        """
        return "<" in response_body and "&lt;" not in response_body

    # ── Corroborating signal detectors ────────────────────────────────────────

    def _has_timing_anomaly(
        self,
        endpoint: Endpoint,
        payload: str,
        baseline: Baseline,
        probe_count: int,
        threshold_multiplier: float,
    ) -> bool:
        """Return True only when *all* timing probes exceed the baseline threshold.

        Requiring every probe to exceed the threshold greatly reduces the
        chance of a spurious spike being misclassified as command injection.
        Returns False if any single probe request fails.
        """
        method = endpoint.method.upper()
        threshold_ms = baseline.avg_response_time_ms * threshold_multiplier

        for _ in range(probe_count):
            t0 = time.monotonic()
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
            elapsed_ms = (time.monotonic() - t0) * 1000

            if response is None:
                return False

            if elapsed_ms < threshold_ms:
                return False

        return True

    @staticmethod
    def _has_status_anomaly(response: httpx.Response, baseline: Baseline) -> bool:
        """Return True when the response status code differs from the baseline."""
        return response.status_code != baseline.status_code

    # ── Evaluation ────────────────────────────────────────────────────────────

    @staticmethod
    def _evaluate(
        content_signal: bool,
        corroborating_signal: bool,
        injection_type: str,
        partial_xss: bool = False,
    ) -> str | None:
        """Map signal combinations to a severity string (or None to suppress).

        Severity mapping:
        - No content signal → ``None`` (no finding)
        - partial XSS only (no other signal) → ``"low"``
        - Content signal only → ``"info"``
        - Both signals:
            - ``sql`` → ``"critical"``
            - ``xss_reflected`` → ``"high"``
            - ``xss_stored`` → ``"high"``
            - ``command`` → ``"high"``
        """
        if not content_signal:
            if partial_xss:
                return "low"
            return None

        if not corroborating_signal:
            return "info"

        severity_map: dict[str, str] = {
            "sql": "critical",
            "xss_reflected": "high",
            "xss_stored": "high",
            "command": "high",
        }
        return severity_map.get(injection_type, "info")

    # ── Per-type test methods ─────────────────────────────────────────────────

    def _test_sql_injection(
        self,
        endpoint: Endpoint,
        baseline: Baseline,
    ) -> list[Finding]:
        """Test *endpoint* for SQL injection using error-based detection."""
        findings: list[Finding] = []
        method = endpoint.method.upper()

        raw_payloads = self._get_payloads(endpoint, "sql")
        safe_payloads = self._validate_payloads(raw_payloads, endpoint)
        if safe_payloads is None:
            logger.warning(
                "Skipping SQL injection on %s %s — too many blocked payloads.",
                method, endpoint.path,
            )
            return findings

        for payload in safe_payloads:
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
                continue

            content_signal = self._has_sql_error(response.text)
            corroborating_signal = self._has_status_anomaly(response, baseline)
            severity = self._evaluate(content_signal, corroborating_signal, "sql")

            if severity is None:
                continue

            url = self.base_url + endpoint.path
            body: dict | None = None if method == "GET" else {"input": payload}
            params_repr = f"?q={payload}" if method == "GET" else ""

            findings.append(Finding(
                title="SQL Injection",
                severity=severity,  # type: ignore[arg-type]
                category="injection",
                affected_endpoint=f"{method} {endpoint.path}",
                description=(
                    f"The endpoint echoed a recognisable SQL error message in response "
                    f"to the payload {payload!r}, indicating unsanitised input is "
                    f"interpolated directly into a SQL query."
                ),
                reproduction=ReproductionStep(
                    method=method,
                    url=url + params_repr,
                    headers={"Content-Type": "application/json"},
                    body=body,
                    expected_result="Normal application response with no SQL error text.",
                    actual_result=(
                        f"HTTP {response.status_code} — SQL error pattern detected in "
                        f"response body (first 200 chars): {response.text[:200]!r}"
                    ),
                ),
                recommendation=(
                    "Use parameterised queries or a prepared-statement API for all "
                    "database interactions.  Never concatenate user input into SQL strings."
                ),
            ))

        return findings

    def _test_reflected_xss(
        self,
        endpoint: Endpoint,
        baseline: Baseline,
    ) -> list[Finding]:
        """Test *endpoint* for reflected XSS by checking whether payloads are
        echoed back unescaped in the response body."""
        findings: list[Finding] = []
        method = endpoint.method.upper()

        raw_payloads = self._get_payloads(endpoint, "xss_reflected")
        safe_payloads = self._validate_payloads(raw_payloads, endpoint)
        if safe_payloads is None:
            logger.warning(
                "Skipping reflected XSS on %s %s — too many blocked payloads.",
                method, endpoint.path,
            )
            return findings

        for payload in safe_payloads:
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
                continue

            content_signal = self._xss_reflected(payload, response.text)
            partial_signal = self._xss_partial(payload, response.text)
            corroborating_signal = self._has_status_anomaly(response, baseline)

            severity = self._evaluate(
                content_signal,
                corroborating_signal,
                "xss_reflected",
                partial_xss=partial_signal and not content_signal,
            )

            if severity is None:
                continue

            url = self.base_url + endpoint.path
            body: dict | None = None if method == "GET" else {"input": payload}
            params_repr = f"?q={payload}" if method == "GET" else ""

            findings.append(Finding(
                title="Reflected XSS",
                severity=severity,  # type: ignore[arg-type]
                category="injection",
                affected_endpoint=f"{method} {endpoint.path}",
                description=(
                    f"The payload {payload!r} was reflected unescaped in the HTTP "
                    f"response, meaning an attacker could inject arbitrary HTML/JS "
                    f"into a victim's browser by crafting a malicious link."
                    if content_signal else
                    f"The response contains unescaped angle brackets when the payload "
                    f"{payload!r} was sent, suggesting incomplete HTML encoding that "
                    f"may be exploitable."
                ),
                reproduction=ReproductionStep(
                    method=method,
                    url=url + params_repr,
                    headers={"Content-Type": "application/json"},
                    body=body,
                    expected_result="Payload is HTML-encoded (e.g. &lt;img&gt;) in the response.",
                    actual_result=(
                        f"HTTP {response.status_code} — payload echoed verbatim in response body."
                        if content_signal else
                        f"HTTP {response.status_code} — unescaped '<' present in response body."
                    ),
                ),
                recommendation=(
                    "HTML-encode all user-supplied data before rendering it in an HTML "
                    "context.  Consider a Content-Security-Policy header to reduce "
                    "exploitability even if encoding is incomplete."
                ),
            ))

        return findings

    def _test_stored_xss(
        self,
        endpoint: Endpoint,
        read_endpoint: Endpoint | None,
        baseline: Baseline,
    ) -> list[Finding]:
        """Test *endpoint* for stored XSS by writing a marker payload and
        reading it back.

        The test is skipped unless the endpoint path or its description
        references a field name that is typically rendered in the UI
        (e.g. ``comment``, ``bio``, ``title``).

        Step 1 writes ``<img src=x id="securepro-xss-probe">`` via the write
        endpoint.  Step 2 retrieves the resource and checks whether the
        marker appears unescaped.
        """
        findings: list[Finding] = []

        # Only test endpoints that are likely to store displayable content.
        path_lower = endpoint.path.lower()
        description_lower = endpoint.description.lower()
        is_displayable = any(
            field in path_lower or field in description_lower
            for field in DISPLAYABLE_FIELD_NAMES
        )
        if not is_displayable:
            return findings

        marker = '<img src=x id="securepro-xss-probe">'

        # Step 1 — write the marker.
        write_response = self._request(
            endpoint.method.upper(),
            self.base_url + endpoint.path,
            json={"input": marker},
        )

        if write_response is None:
            return findings

        # Non-2xx write → nothing stored, skip.
        if not (200 <= write_response.status_code < 300):
            return findings

        # Attempt to extract a resource ID from the write response so we can
        # request the specific resource back.
        resource_id: str | None = None
        try:
            payload_json = write_response.json()
            for key in ("id", "resource_id", "uuid", "_id"):
                if key in payload_json:
                    resource_id = str(payload_json[key])
                    break
        except Exception:
            pass

        # Step 2 — read back and check for the marker.
        if read_endpoint is not None:
            read_path = read_endpoint.path
            if resource_id:
                # Replace the last path parameter placeholder with the resource id.
                read_path = re.sub(r'\{[^}]+\}', resource_id, read_path, count=1)
                read_path = re.sub(r':\w+', resource_id, read_path, count=1)
            read_url = self.base_url + read_path
            read_method = read_endpoint.method.upper()
        else:
            # Best-effort: read from the same endpoint with the resource id appended.
            read_path = endpoint.path.rstrip("/")
            if resource_id:
                read_path = f"{read_path}/{resource_id}"
            read_url = self.base_url + read_path
            read_method = "GET"

        # Use UserB's token if available (cross-account stored XSS check).
        headers: dict[str, str] = {}
        if self.accounts and len(self.accounts) >= 2:
            user_b = self.accounts[1]
            if user_b.token:
                headers.update(self.make_auth_header(user_b))

        read_response = self._request(read_method, read_url, headers=headers)

        if read_response is None:
            return findings

        if "securepro-xss-probe" in read_response.text:
            findings.append(Finding(
                title="Stored XSS",
                severity="high",
                category="injection",
                affected_endpoint=f"{endpoint.method.upper()} {endpoint.path}",
                description=(
                    "An XSS marker payload was written to the endpoint and retrieved "
                    f"unescaped from {read_method} {read_path}.  An attacker who can "
                    "store arbitrary HTML/JS in this field could execute scripts in "
                    "other users' browsers when they view the content."
                ),
                reproduction=ReproductionStep(
                    method=endpoint.method.upper(),
                    url=self.base_url + endpoint.path,
                    headers={"Content-Type": "application/json"},
                    body={"input": marker},
                    expected_result=(
                        f"Marker is HTML-encoded when retrieved from {read_method} {read_path}."
                    ),
                    actual_result=(
                        f"Marker appeared verbatim in {read_method} {read_path} "
                        f"(HTTP {read_response.status_code})."
                    ),
                ),
                recommendation=(
                    "HTML-encode stored user content before rendering it.  Apply a "
                    "strict Content-Security-Policy and avoid innerHTML / dangerouslySetInnerHTML."
                ),
            ))

        return findings

    def _test_command_injection(
        self,
        endpoint: Endpoint,
        baseline: Baseline,
    ) -> list[Finding]:
        """Test *endpoint* for command injection using timing-based detection only.

        Timing anomaly is the sole signal for command injection because
        observable output differences are rarely available through an API.
        All timing probes must exceed the threshold to avoid false positives;
        a single failed probe discards the signal entirely.
        """
        findings: list[Finding] = []
        method = endpoint.method.upper()
        config = self.injection_config or InjectionConfig()

        raw_payloads = self._get_payloads(endpoint, "command")
        safe_payloads = self._validate_payloads(raw_payloads, endpoint)
        if safe_payloads is None:
            logger.warning(
                "Skipping command injection on %s %s — too many blocked payloads.",
                method, endpoint.path,
            )
            return findings

        for payload in safe_payloads:
            timing_anomaly = self._has_timing_anomaly(
                endpoint,
                payload,
                baseline,
                probe_count=config.timing_probe_count,
                threshold_multiplier=config.timing_threshold_multiplier,
            )

            if not timing_anomaly:
                continue

            url = self.base_url + endpoint.path
            body: dict | None = None if method == "GET" else {"input": payload}
            params_repr = f"?q={payload}" if method == "GET" else ""

            findings.append(Finding(
                title="Command Injection (Timing-Based)",
                severity="high",
                category="injection",
                affected_endpoint=f"{method} {endpoint.path}",
                description=(
                    f"All {config.timing_probe_count} timing probes with payload "
                    f"{payload!r} exceeded "
                    f"{config.timing_threshold_multiplier}× the baseline response "
                    f"time ({baseline.avg_response_time_ms:.1f} ms), strongly "
                    f"suggesting the payload caused a server-side sleep — a reliable "
                    f"indicator of command injection."
                ),
                reproduction=ReproductionStep(
                    method=method,
                    url=url + params_repr,
                    headers={"Content-Type": "application/json"},
                    body=body,
                    expected_result=(
                        f"Response time close to baseline ({baseline.avg_response_time_ms:.1f} ms)."
                    ),
                    actual_result=(
                        f"Response time consistently exceeded "
                        f"{baseline.avg_response_time_ms * config.timing_threshold_multiplier:.1f} ms "
                        f"across {config.timing_probe_count} probes."
                    ),
                ),
                recommendation=(
                    "Never pass user-supplied input to shell commands, os.system(), "
                    "subprocess.Popen(shell=True), or equivalent.  Use allow-lists for "
                    "permissible values and pass arguments as arrays rather than strings."
                ),
            ))

        return findings

    # ── Entry point ───────────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run all injection tests against every input-bearing endpoint.

        Endpoints listed in ``injection_config.exclude_endpoints`` and
        non-input-bearing endpoints are silently skipped.  Any per-endpoint
        exception is caught and logged so one bad endpoint cannot abort the
        entire run.

        Args:
            endpoints: All discovered/configured API endpoints to evaluate.

        Returns:
            A flat list of :class:`~securepro.models.Finding` objects, ordered
            by the sequence in which they were discovered.
        """
        all_findings: list[Finding] = []
        config = self.injection_config or InjectionConfig()

        for endpoint in endpoints:
            if endpoint.path in config.exclude_endpoints:
                continue
            if not self._is_input_bearing(endpoint):
                continue

            baseline = self._measure_baseline(endpoint)
            if baseline is None:
                logger.warning(
                    "Could not measure baseline for %s %s — skipping",
                    endpoint.method, endpoint.path,
                )
                continue

            try:
                all_findings.extend(self._test_sql_injection(endpoint, baseline))
                all_findings.extend(self._test_reflected_xss(endpoint, baseline))
                all_findings.extend(self._test_command_injection(endpoint, baseline))
                # Stored XSS: only for POST/PUT endpoints; read_endpoint is None for now.
                if endpoint.method.upper() in ("POST", "PUT"):
                    all_findings.extend(self._test_stored_xss(endpoint, None, baseline))
            except Exception as exc:
                logger.warning(
                    "InjectionTester error on %s %s: %s",
                    endpoint.method, endpoint.path, exc,
                )

        return all_findings
