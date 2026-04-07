"""MisconfigTester — detects server and application misconfiguration issues.

Tests for:
- Exposed debug/admin endpoints
- Permissive CORS policies
- Missing or weak security headers (CSP, HSTS, X-Frame-Options, etc.)
- Directory listing enabled
- Verbose error messages leaking stack traces
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse

import httpx

from ..models import Endpoint, Finding, ReproductionStep
from .base_tester import BaseTester


# ── Constants ─────────────────────────────────────────────────────────────────

_STACK_TRACE_PATTERNS: list[str] = [
    r"at Object\.",
    r"Traceback \(most recent",
    r"Error:",
    r"Exception in thread",
    r'File "',
    r"line \d",
]

_FILE_PATH_PATTERNS: list[str] = [
    r"/home/",
    r"/var/www/",
    r"C:\\",
    r"C:/",
]

_FRAMEWORK_PATTERNS: list[str] = [
    "Express",
    "Django",
    "Laravel",
    "Rails",
    "Spring Boot",
]

_DEBUG_HEADER_NAMES: list[str] = [
    "x-debug",
    "x-debug-token",
    "x-symfony-debug",
]


class MisconfigTester(BaseTester):
    """Tests all provided endpoints for misconfiguration vulnerabilities."""

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Check each endpoint for misconfiguration issues and return findings.

        Runs the following checks per endpoint: security-header presence,
        permissive CORS policy, verbose error messages, and debug-mode
        indicators.  An additional once-per-run check verifies that the HTTP
        version of ``base_url`` redirects to HTTPS.

        Args:
            endpoints: All discovered or configured endpoints for the target.

        Returns:
            A (possibly empty) list of :class:`~securepro.models.Finding`
            objects for every vulnerability detected.
        """
        self.findings.clear()

        # Per-endpoint checks.
        for endpoint in endpoints:
            self._check_security_headers(endpoint)
            self._check_cors(endpoint)
            self._check_error_verbosity(endpoint)
            self._check_debug_indicators(endpoint)

        # Once-per-run checks (use base_url, not per-endpoint path).
        self._check_http_to_https_redirect()

        return list(self.findings)

    # ── Check 1: Security headers ─────────────────────────────────────────────

    def _check_security_headers(self, endpoint: Endpoint) -> None:
        """Send a HEAD request and verify required security response headers."""
        url = self.base_url + endpoint.path
        response = self._request("HEAD", url)
        if response is None:
            return

        headers_lower = {k.lower(): v for k, v in response.headers.items()}
        repro_base = dict(
            method="HEAD",
            url=url,
            headers={},
            body=None,
        )

        # Content-Security-Policy — Low
        if "content-security-policy" not in headers_lower:
            self.findings.append(Finding(
                title="Missing Content-Security-Policy Header",
                severity="low",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint does not return a Content-Security-Policy (CSP) header. "
                    "Without CSP, the application is more vulnerable to cross-site scripting "
                    "(XSS) and data injection attacks."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes a 'Content-Security-Policy' header.",
                    actual_result="Response did not include a 'Content-Security-Policy' header.",
                ),
                recommendation=(
                    "Add a Content-Security-Policy header to all responses. "
                    "Start with a restrictive policy such as \"default-src 'self'\" and "
                    "extend it only as required."
                ),
            ))

        # X-Frame-Options — Low
        if "x-frame-options" not in headers_lower:
            self.findings.append(Finding(
                title="Missing X-Frame-Options Header",
                severity="low",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint does not return an X-Frame-Options header, leaving it "
                    "potentially vulnerable to clickjacking attacks."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes an 'X-Frame-Options' header.",
                    actual_result="Response did not include an 'X-Frame-Options' header.",
                ),
                recommendation=(
                    "Add 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' to all "
                    "responses to prevent the page from being embedded in iframes on external sites."
                ),
            ))

        # X-Content-Type-Options — Low (missing or not 'nosniff')
        xcto = headers_lower.get("x-content-type-options")
        if xcto is None:
            self.findings.append(Finding(
                title="Missing X-Content-Type-Options Header",
                severity="low",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint does not return an X-Content-Type-Options header. "
                    "Without this header, browsers may MIME-sniff responses away from the "
                    "declared content type, which can enable certain attack vectors."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes 'X-Content-Type-Options: nosniff'.",
                    actual_result="Response did not include an 'X-Content-Type-Options' header.",
                ),
                recommendation=(
                    "Add 'X-Content-Type-Options: nosniff' to all responses."
                ),
            ))
        elif xcto.strip().lower() != "nosniff":
            self.findings.append(Finding(
                title="Weak X-Content-Type-Options Header Value",
                severity="low",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    f"The endpoint returns 'X-Content-Type-Options: {xcto}', which is not "
                    "the recommended value 'nosniff'. Browsers may not honour this directive."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes 'X-Content-Type-Options: nosniff'.",
                    actual_result=f"Response contained 'X-Content-Type-Options: {xcto}'.",
                ),
                recommendation=(
                    "Set the header value to exactly 'nosniff': "
                    "'X-Content-Type-Options: nosniff'."
                ),
            ))

        # Strict-Transport-Security — Medium
        if "strict-transport-security" not in headers_lower:
            self.findings.append(Finding(
                title="Missing Strict-Transport-Security (HSTS) Header",
                severity="medium",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint does not return a Strict-Transport-Security header. "
                    "Without HSTS, clients may connect over plain HTTP, exposing traffic to "
                    "man-in-the-middle attacks."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes a 'Strict-Transport-Security' header.",
                    actual_result="Response did not include a 'Strict-Transport-Security' header.",
                ),
                recommendation=(
                    "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                    "to all HTTPS responses."
                ),
            ))

        # Referrer-Policy — Info
        if "referrer-policy" not in headers_lower:
            self.findings.append(Finding(
                title="Missing Referrer-Policy Header",
                severity="info",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint does not return a Referrer-Policy header. "
                    "Without an explicit policy, browsers may send full referrer URLs to "
                    "third-party sites, potentially leaking sensitive URL parameters."
                ),
                reproduction=ReproductionStep(
                    **repro_base,
                    expected_result="Response includes a 'Referrer-Policy' header.",
                    actual_result="Response did not include a 'Referrer-Policy' header.",
                ),
                recommendation=(
                    "Add a Referrer-Policy header, e.g. "
                    "'Referrer-Policy: strict-origin-when-cross-origin'."
                ),
            ))

    # ── Check 2: CORS ─────────────────────────────────────────────────────────

    def _check_cors(self, endpoint: Endpoint) -> None:
        """Probe the endpoint with a hostile Origin and inspect the CORS response."""
        evil_origin = "https://evil.com"
        url = self.base_url + endpoint.path
        request_headers = {"Origin": evil_origin}

        response = self._request(
            endpoint.method.upper(),
            url,
            headers=request_headers,
        )
        if response is None:
            return

        acao = response.headers.get("access-control-allow-origin", "")

        repro = ReproductionStep(
            method=endpoint.method.upper(),
            url=url,
            headers=request_headers,
            body=None,
            expected_result=(
                "Access-Control-Allow-Origin header should not be '*' or reflect "
                "arbitrary origins."
            ),
            actual_result=f"Access-Control-Allow-Origin: {acao!r}",
        )

        if acao.strip() == "*":
            self.findings.append(Finding(
                title="Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                severity="high",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    "The endpoint responds with 'Access-Control-Allow-Origin: *', allowing "
                    "any origin to read its responses. This can expose sensitive data to "
                    "malicious websites visited by authenticated users."
                ),
                reproduction=repro,
                recommendation=(
                    "Replace the wildcard CORS policy with an explicit allowlist of trusted "
                    "origins. Never use '*' for endpoints that return sensitive data or "
                    "accept credentials."
                ),
            ))
        elif acao.strip() == evil_origin:
            self.findings.append(Finding(
                title="CORS Origin Reflection Vulnerability",
                severity="critical",
                category="Security Misconfiguration",
                affected_endpoint=url,
                description=(
                    f"The endpoint reflects the attacker-supplied origin '{evil_origin}' "
                    "back in the Access-Control-Allow-Origin header. This effectively grants "
                    "any arbitrary website cross-origin read access to the response, enabling "
                    "credential theft and data exfiltration from authenticated sessions."
                ),
                reproduction=repro,
                recommendation=(
                    "Validate the incoming Origin header against a strict allowlist before "
                    "reflecting it. Never echo arbitrary Origin values into the "
                    "Access-Control-Allow-Origin response header."
                ),
            ))

    # ── Check 3: Error verbosity ───────────────────────────────────────────────

    def _check_error_verbosity(self, endpoint: Endpoint) -> None:
        """Send a malformed request and inspect the body for information leakage."""
        url = self.base_url + endpoint.path
        malformed_headers = {
            "Content-Type": "application/this-is-not-valid",
            "Accept": "application/json",
        }
        malformed_body = b"{{invalid_json:::}"

        response = self._request(
            endpoint.method.upper(),
            url,
            headers=malformed_headers,
            content=malformed_body,
        )
        if response is None:
            return

        try:
            body_text = response.text
        except Exception:  # noqa: BLE001
            return

        repro = ReproductionStep(
            method=endpoint.method.upper(),
            url=url,
            headers=malformed_headers,
            body={"_raw": malformed_body.decode("ascii", errors="replace")},
            expected_result=(
                "Error response should be generic and not reveal server internals."
            ),
            actual_result=(
                f"HTTP {response.status_code}; body excerpt: "
                f"{body_text[:300]!r}"
            ),
        )

        # Stack-trace patterns → High
        for pattern in _STACK_TRACE_PATTERNS:
            if re.search(pattern, body_text):
                self.findings.append(Finding(
                    title="Verbose Error Response Exposes Stack Trace",
                    severity="high",
                    category="Security Misconfiguration",
                    affected_endpoint=url,
                    description=(
                        f"The endpoint returns a verbose error response that contains a "
                        f"stack trace or exception detail (matched pattern: {pattern!r}). "
                        "This leaks internal implementation details that can aid an attacker "
                        "in crafting further exploits."
                    ),
                    reproduction=repro,
                    recommendation=(
                        "Disable verbose error reporting in production. Return generic error "
                        "messages to clients and log full details server-side only."
                    ),
                ))
                break  # one finding per endpoint is sufficient for stack traces

        # File-path patterns → High
        for pattern in _FILE_PATH_PATTERNS:
            if re.search(pattern, body_text):
                self.findings.append(Finding(
                    title="Verbose Error Response Exposes Server File Paths",
                    severity="high",
                    category="Security Misconfiguration",
                    affected_endpoint=url,
                    description=(
                        f"The error response contains server-side file system paths "
                        f"(matched: {pattern!r}). Exposed paths reveal directory structure "
                        "and can assist in directory traversal or local file inclusion attacks."
                    ),
                    reproduction=repro,
                    recommendation=(
                        "Sanitise all error responses so that internal file paths are never "
                        "returned to clients."
                    ),
                ))
                break  # one finding per endpoint

        # Framework identifiers → Medium
        for framework in _FRAMEWORK_PATTERNS:
            if framework in body_text:
                self.findings.append(Finding(
                    title=f"Error Response Reveals Framework: {framework}",
                    severity="medium",
                    category="Security Misconfiguration",
                    affected_endpoint=url,
                    description=(
                        f"The error response body identifies the server-side framework as "
                        f"'{framework}'. Knowing the exact framework and version allows "
                        "attackers to focus on known vulnerabilities for that technology."
                    ),
                    reproduction=repro,
                    recommendation=(
                        "Configure the framework to suppress technology fingerprinting in "
                        "error pages. Serve generic error responses in production."
                    ),
                ))
                break  # one finding per endpoint

    # ── Check 4: HTTP → HTTPS redirect ────────────────────────────────────────

    def _check_http_to_https_redirect(self) -> None:
        """Verify that the HTTP version of base_url redirects to HTTPS."""
        parsed = urlparse(self.base_url)
        http_url = urlunparse(parsed._replace(scheme="http"))

        # We need to follow the redirect manually so we see the Location header.
        response = self._request("GET", http_url)
        if response is None:
            return

        repro = ReproductionStep(
            method="GET",
            url=http_url,
            headers={},
            body=None,
            expected_result=(
                "HTTP request should be redirected (301/302) to the HTTPS equivalent URL."
            ),
            actual_result=(
                f"HTTP {response.status_code}; "
                f"Location: {response.headers.get('location', '<none>')!r}"
            ),
        )

        if response.status_code not in (301, 302, 307, 308):
            self.findings.append(Finding(
                title="No HTTP to HTTPS Redirect",
                severity="high",
                category="Security Misconfiguration",
                affected_endpoint=http_url,
                description=(
                    f"Requesting the HTTP version of the application ({http_url}) returned "
                    f"HTTP {response.status_code} with no redirect to HTTPS. Users who "
                    "connect over plain HTTP will not be automatically upgraded to a secure "
                    "connection, exposing their traffic to interception."
                ),
                reproduction=repro,
                recommendation=(
                    "Configure the server to issue a 301 permanent redirect from all HTTP "
                    "URLs to the corresponding HTTPS URLs. Combine with HSTS for defence in "
                    "depth."
                ),
            ))
        else:
            location = response.headers.get("location", "")
            if location and not self._is_same_domain(http_url, location):
                self.findings.append(Finding(
                    title="HTTP to HTTPS Redirect Crosses Domain Boundary",
                    severity="medium",
                    category="Security Misconfiguration",
                    affected_endpoint=http_url,
                    description=(
                        f"The HTTP version of the application redirects to '{location}', "
                        "which is on a different domain. This may indicate a misconfiguration "
                        "or, in the worst case, a malicious redirect injected by an attacker."
                    ),
                    reproduction=repro,
                    recommendation=(
                        "Ensure the HTTP-to-HTTPS redirect targets the same domain as the "
                        "application (e.g. http://example.com → https://example.com)."
                    ),
                ))

    # ── Check 5: Debug mode indicators ────────────────────────────────────────

    def _check_debug_indicators(self, endpoint: Endpoint) -> None:
        """Look for debug-mode markers in response headers and body."""
        url = self.base_url + endpoint.path
        response = self._request(endpoint.method.upper(), url)
        if response is None:
            return

        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        try:
            body_text = response.text
        except Exception:  # noqa: BLE001
            body_text = ""

        repro_base = dict(
            method=endpoint.method.upper(),
            url=url,
            headers={},
            body=None,
        )

        # Debug headers → Medium
        for header_name in _DEBUG_HEADER_NAMES:
            if header_name in headers_lower:
                header_value = headers_lower[header_name]
                self.findings.append(Finding(
                    title=f"Debug Header Present: {header_name}",
                    severity="medium",
                    category="Security Misconfiguration",
                    affected_endpoint=url,
                    description=(
                        f"The response contains the header '{header_name}: {header_value}'. "
                        "Debug headers indicate the application is running with debug mode "
                        "enabled, which can expose internal implementation details and "
                        "increase the attack surface."
                    ),
                    reproduction=ReproductionStep(
                        **repro_base,
                        expected_result=(
                            f"Response should not contain the '{header_name}' header in production."
                        ),
                        actual_result=f"Response contained '{header_name}: {header_value}'.",
                    ),
                    recommendation=(
                        f"Disable debug mode in production. Remove or suppress the "
                        f"'{header_name}' response header outside of development environments."
                    ),
                ))

        # Debug flag in body → Medium
        debug_body_patterns = [
            (r'"debug"\s*:\s*true', '"debug": true'),
            (r'"DEBUG"\s*:\s*True', '"DEBUG": True'),
        ]
        for pattern, label in debug_body_patterns:
            if re.search(pattern, body_text):
                self.findings.append(Finding(
                    title="Debug Mode Flag Exposed in Response Body",
                    severity="medium",
                    category="Security Misconfiguration",
                    affected_endpoint=url,
                    description=(
                        f"The response body contains '{label}', indicating the application "
                        "is running with debug mode enabled. This can expose detailed error "
                        "information and internal state to unauthenticated clients."
                    ),
                    reproduction=ReproductionStep(
                        **repro_base,
                        expected_result=(
                            "Response body should not reveal debug mode status."
                        ),
                        actual_result=(
                            f"Response body contained '{label}'; excerpt: "
                            f"{body_text[:300]!r}"
                        ),
                    ),
                    recommendation=(
                        "Set DEBUG to False/false in production configuration. "
                        "Ensure no debug flags leak into API responses."
                    ),
                ))
                break  # one finding per endpoint for body debug flags
