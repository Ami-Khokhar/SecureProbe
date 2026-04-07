"""Tests for MisconfigTester.

Covers detection of:
- Missing security headers (CSP, HSTS)
- Permissive and reflected CORS responses
- Missing HTTP-to-HTTPS redirect
- Verbose error messages containing stack traces
- Clean application producing no findings
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import Endpoint, RunConfig
from securepro.testers.misconfig_tester import MisconfigTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_config(base_url: str = "https://example.com") -> RunConfig:
    """Return a minimal RunConfig pointing at *base_url*."""
    return RunConfig(base_url=base_url, routes=[])


def make_endpoint(
    path: str = "/api/test",
    method: str = "GET",
    auth_required: bool = False,
) -> Endpoint:
    """Return an Endpoint with sensible defaults."""
    return Endpoint(path=path, method=method, auth_required=auth_required)


def make_response(
    status_code: int = 200,
    headers: dict | None = None,
    text: str = "",
    is_redirect: bool = False,
) -> MagicMock:
    """Build a MagicMock that behaves like an httpx.Response.

    Parameters
    ----------
    status_code:
        HTTP status code to return from ``response.status_code``.
    headers:
        Mapping of header names to values. An empty dict is used when None.
    text:
        Response body text exposed via ``response.text``.
    is_redirect:
        Whether ``response.is_redirect`` returns True.
    """
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.headers = httpx.Headers(headers or {})
    mock_resp.text = text
    mock_resp.is_redirect = is_redirect
    return mock_resp


def make_tester(base_url: str = "https://example.com") -> MisconfigTester:
    """Instantiate a MisconfigTester backed by a mock httpx.Client."""
    mock_client = MagicMock(spec=httpx.Client)
    return MisconfigTester(base_url=base_url, client=mock_client)


# ── Secure headers present (helper dict used by clean-app test) ────────────────

_SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


# ── Test class ─────────────────────────────────────────────────────────────────


class TestMisconfigTester:
    """Unit tests for MisconfigTester."""

    # ── Security headers ──────────────────────────────────────────────────────

    def test_missing_csp_header(self):
        """Missing Content-Security-Policy header produces a Low severity finding
        with category 'Security Misconfiguration'."""
        tester = make_tester()
        endpoint = make_endpoint()

        # Response returned for every internal _request call.
        # _check_security_headers uses HEAD; subsequent checks also call _request.
        # Provide headers that satisfy all other header checks so only CSP is missing.
        headers_without_csp = {
            k: v for k, v in _SECURE_HEADERS.items()
            if k != "Content-Security-Policy"
        }
        mock_resp = make_response(headers=headers_without_csp)

        with patch.object(tester, "_request", return_value=mock_resp):
            findings = tester.run([endpoint])

        csp_findings = [
            f for f in findings
            if "Content-Security-Policy" in f.title
        ]
        assert len(csp_findings) == 1
        finding = csp_findings[0]
        assert finding.severity == "low"
        assert finding.category == "Security Misconfiguration"

    def test_missing_hsts(self):
        """Missing Strict-Transport-Security header produces a Medium severity finding."""
        tester = make_tester()
        endpoint = make_endpoint()

        headers_without_hsts = {
            k: v for k, v in _SECURE_HEADERS.items()
            if k != "Strict-Transport-Security"
        }
        mock_resp = make_response(headers=headers_without_hsts)

        with patch.object(tester, "_request", return_value=mock_resp):
            findings = tester.run([endpoint])

        hsts_findings = [f for f in findings if "Strict-Transport-Security" in f.title]
        assert len(hsts_findings) == 1
        assert hsts_findings[0].severity == "medium"

    # ── CORS ──────────────────────────────────────────────────────────────────

    def test_cors_wildcard(self):
        """An Access-Control-Allow-Origin: * response produces a High severity finding
        with category 'Security Misconfiguration'."""
        tester = make_tester()
        endpoint = make_endpoint()

        cors_wildcard_headers = dict(_SECURE_HEADERS)
        cors_wildcard_headers["Access-Control-Allow-Origin"] = "*"
        mock_resp = make_response(headers=cors_wildcard_headers)

        with patch.object(tester, "_request", return_value=mock_resp):
            findings = tester.run([endpoint])

        cors_findings = [f for f in findings if "Wildcard CORS" in f.title]
        assert len(cors_findings) == 1
        finding = cors_findings[0]
        assert finding.severity == "high"
        assert finding.category == "Security Misconfiguration"

    def test_cors_reflect_evil(self):
        """When the server reflects the attacker-supplied Origin 'https://evil.com' exactly,
        a Critical severity CORS Origin Reflection finding is produced."""
        tester = make_tester()
        endpoint = make_endpoint()

        cors_reflect_headers = dict(_SECURE_HEADERS)
        cors_reflect_headers["Access-Control-Allow-Origin"] = "https://evil.com"
        mock_resp = make_response(headers=cors_reflect_headers)

        with patch.object(tester, "_request", return_value=mock_resp):
            findings = tester.run([endpoint])

        reflect_findings = [f for f in findings if "CORS Origin Reflection" in f.title]
        assert len(reflect_findings) == 1
        assert reflect_findings[0].severity == "critical"

    # ── HTTP → HTTPS redirect ─────────────────────────────────────────────────

    def test_no_http_redirect(self):
        """When the HTTP version of base_url returns 200 (no redirect), a High severity
        'No HTTP to HTTPS Redirect' finding is produced."""
        tester = make_tester(base_url="https://example.com")
        endpoint = make_endpoint()

        # All per-endpoint calls return a response with all security headers so that
        # no header/CORS/verbosity findings fire; the once-per-run redirect check
        # receives a 200, which triggers the finding.
        good_resp = make_response(status_code=200, headers=dict(_SECURE_HEADERS))

        with patch.object(tester, "_request", return_value=good_resp):
            findings = tester.run([endpoint])

        redirect_findings = [f for f in findings if "No HTTP to HTTPS Redirect" in f.title]
        assert len(redirect_findings) == 1
        assert redirect_findings[0].severity == "high"

    # ── Error verbosity ───────────────────────────────────────────────────────

    def test_error_verbosity_stack_trace(self):
        """A response body containing a Python traceback string triggers a High severity
        'Verbose Error Response Exposes Stack Trace' finding."""
        tester = make_tester()
        endpoint = make_endpoint()

        stack_trace_body = (
            "Traceback (most recent call last):\n"
            '  File "/app/views.py", line 42, in handle\n'
            "    raise ValueError('boom')\n"
            "ValueError: boom\n"
        )
        # Return a response with all security headers so no header findings fire,
        # but with a stack-trace body so the error verbosity check triggers.
        error_resp = make_response(
            status_code=500,
            headers=dict(_SECURE_HEADERS),
            text=stack_trace_body,
        )

        with patch.object(tester, "_request", return_value=error_resp):
            findings = tester.run([endpoint])

        stack_findings = [f for f in findings if "Stack Trace" in f.title]
        assert len(stack_findings) == 1
        assert stack_findings[0].severity == "high"

    # ── Clean application ─────────────────────────────────────────────────────

    def test_clean_app_no_findings(self):
        """An application that returns all required security headers, no CORS issues,
        a 301 redirect on HTTP, and no stack traces produces zero findings."""
        tester = make_tester(base_url="https://example.com")
        endpoint = make_endpoint()

        # Used for all per-endpoint checks (HEAD, GET/method, malformed POST, GET).
        good_resp = make_response(
            status_code=200,
            headers=dict(_SECURE_HEADERS),
            text='{"message": "ok"}',
        )
        # Used for the once-per-run HTTP→HTTPS redirect check: 301 with same-domain Location.
        redirect_resp = make_response(
            status_code=301,
            headers={**dict(_SECURE_HEADERS), "Location": "https://example.com/"},
            is_redirect=True,
        )

        call_count = 0

        def _request_side_effect(method, url, **kwargs):
            """Return redirect_resp for the http:// redirect check, good_resp otherwise."""
            nonlocal call_count
            call_count += 1
            if url.startswith("http://"):
                return redirect_resp
            return good_resp

        with patch.object(tester, "_request", side_effect=_request_side_effect):
            findings = tester.run([endpoint])

        assert findings == [], (
            f"Expected no findings for a clean app, but got: "
            + ", ".join(f.title for f in findings)
        )
