"""DataExposureTester — detects sensitive data exposure in API responses.

Tests for:
- PII (emails, phone numbers, SSNs) returned in response bodies
- API keys or secrets embedded in responses
- Excessive data exposure (returning more fields than necessary)
- Sensitive data in error messages
- Unmasked financial or health data
- Server information leakage in response headers
- Stack traces and internal paths in error responses
"""

from __future__ import annotations

import re
import uuid
import random
import string
from typing import Any

import httpx
from rich.console import Console

from ..models import Endpoint, Finding, ReproductionStep, TestAccount
from .base_tester import BaseTester


# ── Compiled PII regex patterns ───────────────────────────────────────────────

_RE_EMAIL = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
)

_RE_PHONE_INTL = re.compile(
    r"\+?[1-9]\d{1,14}"
)

_RE_PHONE_US = re.compile(
    r"(\+\d{1,3}[\s.\-])?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}"
)

_RE_SSN = re.compile(
    r"\d{3}-\d{2}-\d{4}"
)

_RE_SSN_BARE = re.compile(
    r"\b\d{9}\b"
)

_RE_CREDIT_CARD = re.compile(
    r"\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}"
)

# Mapping of pattern name → compiled regex
_PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": _RE_EMAIL,
    "phone_us": _RE_PHONE_US,
    "ssn": _RE_SSN,
    "ssn_bare": _RE_SSN_BARE,
    "credit_card": _RE_CREDIT_CARD,
}

# ── Stack-trace / internal-path indicators ────────────────────────────────────

_STACK_TRACE_PATTERNS = [
    r"Traceback \(most recent call last\)",
    r"at\s+\w[\w.$]+\s*\(",          # Java / JS stack frame
    r"at Module\.",
    r"\.py\", line \d+",             # Python traceback
    r"Exception in thread",
    r"java\.lang\.",
    r"System\.Exception",
    r"NullReferenceException",
    r"StackTrace",
    r"stack_trace",
    r"<pre>.*Traceback",
    r"Fatal error:",
    r"Unhandled exception",
]

_INTERNAL_PATH_PATTERNS = [
    r"/home/\w",
    r"/var/\w",
    r"/usr/\w",
    r"/etc/\w",
    r"/opt/\w",
    r"/srv/\w",
    r"C:\\\\",
    r"C:/",
    r"require\(",
    r"import from",
    r"at Module\.",
    r"node_modules/",
    r"site-packages/",
]

_RE_STACK_TRACE = re.compile(
    "|".join(_STACK_TRACE_PATTERNS), re.IGNORECASE | re.DOTALL
)

_RE_INTERNAL_PATH = re.compile(
    "|".join(_INTERNAL_PATH_PATTERNS), re.IGNORECASE
)

# Fields whose presence signals a sensitive-field exposure
_SENSITIVE_FIELD_NAMES = frozenset(
    {"password", "hash", "secret", "api_key", "token", "salt"}
)

_console = Console(stderr=True)


class DataExposureTester(BaseTester):
    """Tests all provided endpoints for sensitive data exposure.

    Performs the following checks against every supplied endpoint:

    1. PII pattern scanning in authenticated JSON responses (requires accounts).
    2. Internal path disclosure via deliberate 404 requests.
    3. Stack-trace exposure triggered by malformed/error-inducing requests.
    4. Server software information leaked through response headers.
    5. Mass-assignment / overly broad response payloads (requires accounts).
    """

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Inspect responses from each endpoint for sensitive data and return findings.

        Parameters
        ----------
        endpoints:
            The list of :class:`~securepro.models.Endpoint` objects to test.

        Returns
        -------
        list[Finding]
            All findings discovered across all endpoints.
        """
        findings: list[Finding] = []

        for endpoint in endpoints:
            _console.log(
                f"[bold cyan]DataExposureTester[/] checking [green]{endpoint.method} "
                f"{endpoint.path}[/]"
            )

            # 1 & 5 — PII scan + mass-assignment (need authenticated accounts)
            if self.accounts:
                findings.extend(self._check_pii_and_mass_assignment(endpoint))
            else:
                _console.log(
                    "[yellow]  Skipping PII / mass-assignment checks — no test accounts.[/]"
                )

            # 2 — 404 path disclosure
            findings.extend(self._check_404_path_disclosure(endpoint))

            # 3 — 500 stack-trace
            findings.extend(self._check_500_stack_trace(endpoint))

            # 4 — Server info in headers (piggyback on a plain GET)
            findings.extend(self._check_server_header_leakage(endpoint))

        return findings

    # ------------------------------------------------------------------
    # Check implementations
    # ------------------------------------------------------------------

    def _check_pii_and_mass_assignment(self, endpoint: Endpoint) -> list[Finding]:
        """Run PII scan and mass-assignment checks for *endpoint* as UserA.

        Parameters
        ----------
        endpoint:
            The endpoint to inspect.

        Returns
        -------
        list[Finding]
            Zero or more findings.
        """
        findings: list[Finding] = []
        account: TestAccount = self.accounts[0]  # UserA
        auth_headers = self._make_auth_header(account)
        url = self.base_url + endpoint.path

        _console.log(f"  [dim]PII scan + mass-assignment → {endpoint.method} {endpoint.path}[/]")

        response = self._get(endpoint.path, headers=auth_headers)
        if response is None:
            _console.log("  [yellow]  Request returned None (network error) — skipping PII/mass-assignment check.[/]")
            return findings

        # Only proceed with JSON responses
        data = self._parse_json_response(response)
        if data is None:
            return findings

        # ── PII scan ──────────────────────────────────────────────────
        pii_hits = self._scan_json_for_pii(data)
        if pii_hits:
            field_summary = "; ".join(
                f"{path!r} ({ptype})" for path, ptype in pii_hits[:10]
            )
            if len(pii_hits) > 10:
                field_summary += f" … and {len(pii_hits) - 10} more"

            findings.append(
                Finding(
                    title="PII Exposed in API Response",
                    severity="high",
                    category="Data Exposure",
                    affected_endpoint=f"{endpoint.method} {endpoint.path}",
                    description=(
                        "The API response contains personally identifiable information (PII) "
                        "that should either be omitted or masked. "
                        f"Affected field paths: {field_summary}."
                    ),
                    reproduction=ReproductionStep(
                        method=endpoint.method,
                        url=url,
                        headers=auth_headers,
                        body=None,
                        expected_result="Response should not contain raw PII values.",
                        actual_result=(
                            f"PII patterns matched at: {field_summary}"
                        ),
                    ),
                    recommendation=(
                        "Mask or remove PII fields from API responses. "
                        "Apply a response schema that explicitly allowlists returned fields. "
                        "Consider using field-level encryption for sensitive data at rest."
                    ),
                )
            )

        # ── Mass assignment / overly broad response ───────────────────
        if isinstance(data, dict):
            top_level_count = len(data)
            sensitive_fields_found = [
                key for key in data if key.lower() in _SENSITIVE_FIELD_NAMES
            ]

            if top_level_count > 20:
                _console.log(
                    f"  [yellow]  Overly broad payload: {top_level_count} top-level fields[/]"
                )
                findings.append(
                    Finding(
                        title="Potentially Overly Broad Response Payload",
                        severity="info",
                        category="Data Exposure",
                        affected_endpoint=f"{endpoint.method} {endpoint.path}",
                        description=(
                            f"The API response contains {top_level_count} top-level fields. "
                            "Returning more data than necessary increases the attack surface "
                            "and may inadvertently expose sensitive information."
                        ),
                        reproduction=ReproductionStep(
                            method=endpoint.method,
                            url=url,
                            headers=auth_headers,
                            body=None,
                            expected_result="Response should include only fields required by the client.",
                            actual_result=(
                                f"Response contained {top_level_count} top-level fields."
                            ),
                        ),
                        recommendation=(
                            "Apply the principle of data minimisation. "
                            "Use a response DTO / serialiser that explicitly defines which "
                            "fields are returned rather than forwarding the entire database row."
                        ),
                    )
                )

            if sensitive_fields_found:
                fields_str = ", ".join(sensitive_fields_found)
                _console.log(
                    f"  [red]  Sensitive fields in response: {fields_str}[/]"
                )
                findings.append(
                    Finding(
                        title="Sensitive Fields in API Response",
                        severity="high",
                        category="Data Exposure",
                        affected_endpoint=f"{endpoint.method} {endpoint.path}",
                        description=(
                            "The API response contains fields with names strongly associated "
                            f"with secrets or credentials: {fields_str}. "
                            "These fields should never be returned to clients."
                        ),
                        reproduction=ReproductionStep(
                            method=endpoint.method,
                            url=url,
                            headers=auth_headers,
                            body=None,
                            expected_result="Sensitive fields must be excluded from API responses.",
                            actual_result=(
                                f"Response contained the following sensitive-named fields: {fields_str}"
                            ),
                        ),
                        recommendation=(
                            "Remove credential and secret fields from all API response serialisers. "
                            "Audit ORM models and DTOs to ensure password hashes, tokens, and "
                            "API keys are never included in outbound JSON."
                        ),
                    )
                )

        elif isinstance(data, list) and data and isinstance(data[0], dict):
            # Examine first item for sensitive field names
            first = data[0]
            sensitive_fields_found = [
                key for key in first if key.lower() in _SENSITIVE_FIELD_NAMES
            ]
            if sensitive_fields_found:
                fields_str = ", ".join(sensitive_fields_found)
                _console.log(
                    f"  [red]  Sensitive fields in list response: {fields_str}[/]"
                )
                findings.append(
                    Finding(
                        title="Sensitive Fields in API Response",
                        severity="high",
                        category="Data Exposure",
                        affected_endpoint=f"{endpoint.method} {endpoint.path}",
                        description=(
                            "The API response (list) contains objects with field names strongly "
                            f"associated with secrets or credentials: {fields_str}."
                        ),
                        reproduction=ReproductionStep(
                            method=endpoint.method,
                            url=url,
                            headers=auth_headers,
                            body=None,
                            expected_result="Sensitive fields must be excluded from API responses.",
                            actual_result=(
                                f"List items contained the following sensitive-named fields: {fields_str}"
                            ),
                        ),
                        recommendation=(
                            "Remove credential and secret fields from all API response serialisers. "
                            "Audit ORM models and DTOs to ensure password hashes, tokens, and "
                            "API keys are never included in outbound JSON."
                        ),
                    )
                )

        return findings

    def _check_404_path_disclosure(self, endpoint: Endpoint) -> list[Finding]:
        """Request a deliberately non-existent resource and inspect the response.

        Parameters
        ----------
        endpoint:
            The endpoint whose path will be extended with a random UUID segment.

        Returns
        -------
        list[Finding]
            Zero or one finding describing internal path disclosure.
        """
        findings: list[Finding] = []
        nonexistent_path = endpoint.path.rstrip("/") + f"/does-not-exist-{uuid.uuid4()}"
        url = self.base_url + nonexistent_path

        _console.log(f"  [dim]404 path-disclosure check → GET {nonexistent_path}[/]")

        response = self._get(nonexistent_path)
        if response is None:
            _console.log("  [yellow]  Request returned None (network error) — skipping 404 path-disclosure check.[/]")
            return findings

        body = self._safe_text(response)
        if body and (self._check_internal_paths(body) or self._check_stack_trace(body)):
            _console.log(
                f"  [yellow]  Internal path/stack-trace leaked in 404 response from {nonexistent_path}[/]"
            )
            findings.append(
                Finding(
                    title="Internal Path Disclosed in 404 Response",
                    severity="medium",
                    category="Information Disclosure",
                    affected_endpoint=f"GET {nonexistent_path}",
                    description=(
                        "The server returns a 404 response that contains internal file-system "
                        "paths, module references, or stack-trace fragments. This gives "
                        "attackers insight into the server's software stack and directory layout."
                    ),
                    reproduction=ReproductionStep(
                        method="GET",
                        url=url,
                        headers={},
                        body=None,
                        expected_result="Generic 404 response without internal detail.",
                        actual_result=(
                            f"Response body contained internal path or stack-trace indicators. "
                            f"Excerpt (first 300 chars): {body[:300]!r}"
                        ),
                    ),
                    recommendation=(
                        "Configure the web framework to return generic, non-revealing error pages. "
                        "Disable debug mode in production. "
                        "Use a custom 404 handler that does not forward exception details."
                    ),
                )
            )

        return findings

    def _check_500_stack_trace(self, endpoint: Endpoint) -> list[Finding]:
        """Send malformed requests intended to trigger a 500 error with stack traces.

        Two probes are sent:

        1. A request with ``Content-Type: text/garbage`` and a random body.
        2. A POST with a deeply nested malformed JSON body.

        Parameters
        ----------
        endpoint:
            The endpoint to probe.

        Returns
        -------
        list[Finding]
            Zero or one finding (de-duplicated across both probes).
        """
        findings: list[Finding] = []
        url = self.base_url + endpoint.path
        found = False  # emit at most one finding per endpoint

        probes: list[tuple[str, dict[str, Any]]] = [
            # Probe 1: garbage Content-Type + random body
            (
                "garbage content-type",
                {
                    "content": "".join(
                        random.choices(string.ascii_letters + string.digits, k=64)
                    ),
                    "headers": {"Content-Type": "text/garbage"},
                },
            ),
            # Probe 2: deeply nested malformed JSON
            (
                "deeply nested JSON",
                {
                    "json": self._build_deeply_nested_json(depth=50),
                },
            ),
        ]

        for probe_name, kwargs in probes:
            if found:
                break

            _console.log(
                f"  [dim]500 stack-trace check ({probe_name}) → {endpoint.method} {endpoint.path}[/]"
            )

            response = self._post(endpoint.path, **kwargs)
            if response is None:
                _console.log(f"  [yellow]  Request returned None (network error) — skipping 500 stack-trace check ({probe_name}).[/]")
                continue

            if response.status_code != 500:
                continue

            body = self._safe_text(response)
            if body and (self._check_stack_trace(body) or self._check_internal_paths(body)):
                _console.log(
                    f"  [red]  Stack-trace / internal path in 500 response ({probe_name})[/]"
                )
                request_headers = dict(response.request.headers) if response.request else {}
                findings.append(
                    Finding(
                        title="Stack Trace Exposed in 500 Response",
                        severity="high",
                        category="Information Disclosure",
                        affected_endpoint=f"{endpoint.method} {endpoint.path}",
                        description=(
                            "A malformed request caused the server to return an HTTP 500 response "
                            "containing a stack trace or internal file-system path. This information "
                            "can be used by attackers to understand the application internals and "
                            "craft more targeted attacks."
                        ),
                        reproduction=ReproductionStep(
                            method=endpoint.method,
                            url=url,
                            headers=request_headers,
                            body=None,
                            expected_result="Generic 500 error response without internal detail.",
                            actual_result=(
                                f"HTTP 500 response body contained stack trace / internal paths "
                                f"(probe: {probe_name}). "
                                f"Excerpt (first 300 chars): {body[:300]!r}"
                            ),
                        ),
                        recommendation=(
                            "Disable detailed error output in production environments. "
                            "Implement a global exception handler that logs errors server-side "
                            "and returns a generic error message to clients. "
                            "Ensure debug mode is off (e.g., DEBUG=False in Django/Flask settings)."
                        ),
                    )
                )
                found = True

        return findings

    def _check_server_header_leakage(self, endpoint: Endpoint) -> list[Finding]:
        """Inspect response headers for software version information.

        Checks for ``Server``, ``X-Powered-By``, ``X-AspNet-Version``, and
        ``X-AspNetMvc-Version`` headers.

        Parameters
        ----------
        endpoint:
            The endpoint to inspect.

        Returns
        -------
        list[Finding]
            One finding per leaking header detected.
        """
        findings: list[Finding] = []
        url = self.base_url + endpoint.path

        _console.log(f"  [dim]Server header leakage check → GET {endpoint.path}[/]")

        response = self._get(endpoint.path)
        if response is None:
            _console.log("  [yellow]  Request returned None (network error) — skipping server-header leakage check.[/]")
            return findings

        headers_to_check = {
            "Server": (
                "Server",
                "The 'Server' response header reveals the web-server software and version "
                "(e.g., Apache/2.4.1, nginx/1.18). This assists attackers in identifying "
                "unpatched software or version-specific exploits.",
            ),
            "X-Powered-By": (
                "X-Powered-By",
                "The 'X-Powered-By' header discloses the application framework or language "
                "(e.g., Express, PHP/7.4). This narrows an attacker's target surface.",
            ),
            "X-AspNet-Version": (
                "X-AspNet-Version",
                "The 'X-AspNet-Version' header reveals the exact .NET runtime version in use.",
            ),
            "X-AspNetMvc-Version": (
                "X-AspNetMvc-Version",
                "The 'X-AspNetMvc-Version' header reveals the ASP.NET MVC framework version.",
            ),
        }

        for header_name, (display_name, description) in headers_to_check.items():
            value = response.headers.get(header_name)
            if value:
                _console.log(
                    f"  [yellow]  Header leak: {header_name}: {value}[/]"
                )
                findings.append(
                    Finding(
                        title=f"Server Information Leaked via {display_name} Header",
                        severity="low",
                        category="Information Disclosure",
                        affected_endpoint=f"GET {endpoint.path}",
                        description=description + f" Observed value: {value!r}.",
                        reproduction=ReproductionStep(
                            method="GET",
                            url=url,
                            headers={},
                            body=None,
                            expected_result=(
                                f"'{header_name}' header should be absent or contain a "
                                "non-version-specific value."
                            ),
                            actual_result=f"Response contained '{header_name}: {value}'.",
                        ),
                        recommendation=(
                            f"Remove or suppress the '{header_name}' response header. "
                            "For nginx, use 'server_tokens off;'. "
                            "For Apache, set 'ServerTokens Prod' and 'ServerSignature Off'. "
                            "For Express, use 'app.disable(\"x-powered-by\")' or the helmet middleware."
                        ),
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Helper methods
    # ------------------------------------------------------------------

    def _make_auth_header(self, account: TestAccount) -> dict[str, str]:
        """Build an auth header for *account* using the configured strategy.

        Delegates to :meth:`BaseTester.make_auth_header` which supports
        bearer, apikey, cookie, and custom header strategies.  Falls back to
        HTTP Basic authentication when no token is available and the account
        has credentials.
        """
        if account.token:
            return self.make_auth_header(account)

        # Fallback to Basic auth if no token (signup-created account with creds only).
        import base64
        credentials = base64.b64encode(
            f"{account.username}:{account.password}".encode()
        ).decode()
        return {"Authorization": f"Basic {credentials}"}

    def _scan_json_for_pii(
        self, data: Any, path: str = ""
    ) -> list[tuple[str, str]]:
        """Recursively walk a JSON-decoded object and report PII matches.

        Parameters
        ----------
        data:
            The JSON-decoded value to scan (dict, list, str, or scalar).
        path:
            Dot-notation path accumulated during recursion (empty string for root).

        Returns
        -------
        list[tuple[str, str]]
            Each entry is ``(field_path, pattern_name)`` for every PII match
            found. A single field path may appear multiple times if it matches
            several patterns.
        """
        hits: list[tuple[str, str]] = []

        if isinstance(data, dict):
            for key, value in data.items():
                child_path = f"{path}.{key}" if path else key
                hits.extend(self._scan_json_for_pii(value, child_path))

        elif isinstance(data, list):
            for index, item in enumerate(data):
                child_path = f"{path}[{index}]"
                hits.extend(self._scan_json_for_pii(item, child_path))

        elif isinstance(data, str):
            for pattern_name, pattern in _PII_PATTERNS.items():
                if pattern.search(data):
                    hits.append((path, pattern_name))

        # Numbers and booleans cannot contain PII in meaningful textual form.
        return hits

    def _check_stack_trace(self, response_text: str) -> bool:
        """Return True if *response_text* appears to contain a stack trace.

        Parameters
        ----------
        response_text:
            The raw response body text to inspect.

        Returns
        -------
        bool
            ``True`` when at least one stack-trace indicator is found.
        """
        return bool(_RE_STACK_TRACE.search(response_text))

    def _check_internal_paths(self, response_text: str) -> bool:
        """Return True if *response_text* contains internal file-system path references.

        Parameters
        ----------
        response_text:
            The raw response body text to inspect.

        Returns
        -------
        bool
            ``True`` when at least one internal-path indicator is found.
        """
        return bool(_RE_INTERNAL_PATH.search(response_text))

    # ------------------------------------------------------------------
    # Private utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_json_response(response: httpx.Response) -> Any | None:
        """Attempt to parse *response* as JSON, returning None on failure.

        Skips binary content types (images, files) without attempting to decode.

        Parameters
        ----------
        response:
            The HTTP response to parse.

        Returns
        -------
        Any | None
            Parsed JSON data, or ``None`` if parsing is not applicable or fails.
        """
        content_type = response.headers.get("Content-Type", "")
        # Skip clearly non-JSON content types (binary data, images, etc.)
        binary_types = (
            "image/", "audio/", "video/", "application/octet-stream",
            "application/pdf", "application/zip",
        )
        if any(content_type.startswith(bt) for bt in binary_types):
            return None

        try:
            return response.json()
        except Exception:
            return None

    @staticmethod
    def _safe_text(response: httpx.Response) -> str | None:
        """Return the response body as text, or None for binary content.

        Parameters
        ----------
        response:
            The HTTP response to read.

        Returns
        -------
        str | None
            Decoded text, or ``None`` if the body appears to be binary or
            decoding fails.
        """
        content_type = response.headers.get("Content-Type", "")
        binary_types = (
            "image/", "audio/", "video/", "application/octet-stream",
            "application/pdf", "application/zip",
        )
        if any(content_type.startswith(bt) for bt in binary_types):
            return None
        try:
            return response.text
        except Exception:
            return None

    @staticmethod
    def _build_deeply_nested_json(depth: int = 50) -> dict[str, Any]:
        """Build a deeply nested JSON-serialisable dict to probe stack overflows.

        Parameters
        ----------
        depth:
            How many nesting levels to create.

        Returns
        -------
        dict[str, Any]
            A dict of the form ``{"a": {"a": {"a": ...}}}``.
        """
        node: dict[str, Any] = {"value": "x"}
        for _ in range(depth):
            node = {"a": node}
        return node
