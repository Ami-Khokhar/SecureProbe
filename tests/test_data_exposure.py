"""Tests for DataExposureTester.

Covers detection of:
- PII (emails) exposed in authenticated JSON responses
- Sensitive field names (password) returned in API responses
- Internal path disclosure in 404 responses
- Stack traces exposed in 500 responses
- Server/framework information in response headers
- Correct skip behaviour when no accounts are configured
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import Endpoint, TestAccount
from securepro.testers.data_exposure_tester import DataExposureTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_endpoint(
    path: str = "/api/users",
    method: str = "GET",
    auth_required: bool = False,
) -> Endpoint:
    """Return an Endpoint with sensible defaults."""
    return Endpoint(path=path, method=method, auth_required=auth_required)


def make_json_response(
    data: object,
    status_code: int = 200,
    extra_headers: dict | None = None,
) -> MagicMock:
    """Build a MagicMock shaped like an httpx.Response that returns JSON body.

    Parameters
    ----------
    data:
        Python object to serialise as the JSON body.
    status_code:
        HTTP status code for the mock response.
    extra_headers:
        Additional headers to merge into the response. ``Content-Type`` defaults
        to ``application/json``.
    """
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)

    body_text = json.dumps(data)

    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.headers = httpx.Headers(headers)
    mock_resp.text = body_text
    mock_resp.json.return_value = data
    # Provide a minimal request stub so _check_500_stack_trace can read headers.
    mock_resp.request = MagicMock()
    mock_resp.request.headers = {}
    return mock_resp


def make_text_response(
    text: str,
    status_code: int = 200,
    extra_headers: dict | None = None,
) -> MagicMock:
    """Build a MagicMock shaped like an httpx.Response with a plain-text body.

    Parameters
    ----------
    text:
        Raw response body text.
    status_code:
        HTTP status code for the mock response.
    extra_headers:
        Additional headers merged into the response.
    """
    headers = {"Content-Type": "text/html"}
    if extra_headers:
        headers.update(extra_headers)

    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.headers = httpx.Headers(headers)
    mock_resp.text = text
    mock_resp.json.side_effect = Exception("not JSON")
    mock_resp.request = MagicMock()
    mock_resp.request.headers = {}
    return mock_resp


def make_account(token: str = "test.token.here") -> TestAccount:
    """Return a minimal TestAccount."""
    return TestAccount(username="user_a", password="pass_a", token=token)


def make_tester(
    base_url: str = "https://example.com",
    accounts: list[TestAccount] | None = None,
) -> DataExposureTester:
    """Instantiate a DataExposureTester backed by a mock httpx.Client."""
    mock_client = MagicMock(spec=httpx.Client)
    return DataExposureTester(
        base_url=base_url,
        client=mock_client,
        accounts=accounts,
    )


# ── Test class ─────────────────────────────────────────────────────────────────


class TestDataExposureTester:
    """Unit tests for DataExposureTester."""

    # ── PII detection ─────────────────────────────────────────────────────────

    def test_pii_email_detected(self):
        """A JSON response containing an email address triggers a High severity
        'PII Exposed in API Response' finding."""
        account = make_account()
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint()

        pii_resp = make_json_response({"email": "user@example.com", "id": 1})
        # Provide a generic no-content response for all other internal checks
        # (404-disclosure GET, 500-probe POST, header-leakage GET) so only the
        # PII finding fires.
        clean_resp = make_json_response({"ok": True})

        call_index: list[int] = [0]

        def request_side_effect(method, url, **kwargs):
            """First _get call (PII check) returns pii_resp; subsequent calls
            return clean_resp so no other findings fire."""
            call_index[0] += 1
            if call_index[0] == 1:
                return pii_resp
            return clean_resp

        with patch.object(tester, "_request", side_effect=request_side_effect):
            findings = tester.run([endpoint])

        pii_findings = [f for f in findings if "PII Exposed" in f.title]
        assert len(pii_findings) == 1
        assert pii_findings[0].severity == "high"
        assert pii_findings[0].category == "Data Exposure"

    def test_no_pii_clean_response(self):
        """A JSON response with only non-PII fields (id, name) produces no PII finding."""
        account = make_account()
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint()

        clean_resp = make_json_response({"id": 123, "name": "Alice"})

        with patch.object(tester, "_request", return_value=clean_resp):
            findings = tester.run([endpoint])

        pii_findings = [f for f in findings if "PII Exposed" in f.title]
        assert pii_findings == []

    # ── Sensitive field names ─────────────────────────────────────────────────

    def test_sensitive_field_password_detected(self):
        """A JSON response containing a 'password' field triggers a High severity
        'Sensitive Fields in API Response' finding."""
        account = make_account()
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint()

        sensitive_resp = make_json_response({"id": 1, "password": "hashed_value"})
        clean_resp = make_json_response({"ok": True})

        call_index: list[int] = [0]

        def request_side_effect(method, url, **kwargs):
            call_index[0] += 1
            if call_index[0] == 1:
                return sensitive_resp
            return clean_resp

        with patch.object(tester, "_request", side_effect=request_side_effect):
            findings = tester.run([endpoint])

        sensitive_findings = [f for f in findings if "Sensitive Fields" in f.title]
        assert len(sensitive_findings) == 1
        assert sensitive_findings[0].severity == "high"
        assert sensitive_findings[0].category == "Data Exposure"

    # ── 404 path disclosure ───────────────────────────────────────────────────

    def test_404_path_disclosure(self):
        """A 404 response that contains an internal filesystem path (e.g.
        '/var/www/app/index.js') triggers a Medium severity 'Internal Path Disclosed
        in 404 Response' finding."""
        tester = make_tester(accounts=None)  # No accounts — skip PII checks
        endpoint = make_endpoint()

        # The 404-disclosure check calls _get on a nonexistent path.  The text
        # contains a server-side filesystem reference.
        disclosure_resp = make_text_response(
            text="Cannot GET /var/www/app/index.js — Not Found",
            status_code=404,
        )
        clean_resp = make_json_response({"ok": True})

        call_index: list[int] = [0]

        def request_side_effect(method, url, **kwargs):
            """First _request is the 404 probe; rest are clean."""
            call_index[0] += 1
            if call_index[0] == 1:
                return disclosure_resp
            return clean_resp

        with patch.object(tester, "_request", side_effect=request_side_effect):
            findings = tester.run([endpoint])

        path_findings = [f for f in findings if "Internal Path Disclosed" in f.title]
        assert len(path_findings) == 1
        assert path_findings[0].severity == "medium"
        assert path_findings[0].category == "Information Disclosure"

    # ── 500 stack trace ───────────────────────────────────────────────────────

    def test_500_stack_trace(self):
        """A 500 response containing a Python traceback triggers a High severity
        'Stack Trace Exposed in 500 Response' finding."""
        tester = make_tester(accounts=None)
        endpoint = make_endpoint()

        stack_trace_text = (
            "Traceback (most recent call last):\n"
            '  File "/app/views.py", line 99, in handler\n'
            "    result = compute()\n"
            "ZeroDivisionError: division by zero\n"
        )
        error_resp = make_text_response(text=stack_trace_text, status_code=500)
        clean_resp = make_json_response({"ok": True})

        call_index: list[int] = [0]

        def request_side_effect(method, url, **kwargs):
            """First _request is the 404 probe (clean); second is the 500 probe
            (_check_500_stack_trace calls _post, which also routes through _request)."""
            call_index[0] += 1
            if call_index[0] == 2:
                # Second call is the first _post probe from _check_500_stack_trace.
                return error_resp
            return clean_resp

        with patch.object(tester, "_request", side_effect=request_side_effect):
            findings = tester.run([endpoint])

        stack_findings = [f for f in findings if "Stack Trace Exposed" in f.title]
        assert len(stack_findings) == 1
        assert stack_findings[0].severity == "high"
        assert stack_findings[0].category == "Information Disclosure"

    # ── Server header leakage ─────────────────────────────────────────────────

    def test_server_header_leakage(self):
        """A response carrying an 'X-Powered-By: Express' header produces a Low
        severity 'Server Information Leaked via X-Powered-By Header' finding."""
        tester = make_tester(accounts=None)
        endpoint = make_endpoint()

        leak_resp = make_json_response(
            data={"ok": True},
            extra_headers={"X-Powered-By": "Express"},
        )

        call_index: list[int] = [0]

        def request_side_effect(method, url, **kwargs):
            """Return the leaky response on the last _get call (server-header check)
            and clean responses for earlier checks."""
            call_index[0] += 1
            # The check order is: _check_404_path_disclosure (1st GET),
            # _check_500_stack_trace (POST calls), _check_server_header_leakage (last GET).
            # We return leak_resp for every call so the header check always fires.
            return leak_resp

        with patch.object(tester, "_request", side_effect=request_side_effect):
            findings = tester.run([endpoint])

        header_findings = [f for f in findings if "X-Powered-By" in f.title]
        assert len(header_findings) >= 1
        assert header_findings[0].severity == "low"
        assert header_findings[0].category == "Information Disclosure"

    # ── No accounts ───────────────────────────────────────────────────────────

    def test_no_accounts_skips_pii_checks(self):
        """When accounts=None, no PII or sensitive-field findings are generated.
        Other checks (404 disclosure, 500 traces, header leakage) may still run."""
        tester = make_tester(accounts=None)
        endpoint = make_endpoint()

        # All responses are benign so only the accounts-gated checks are bypassed.
        clean_resp = make_json_response({"id": 1, "email": "user@example.com"})

        with patch.object(tester, "_request", return_value=clean_resp):
            findings = tester.run([endpoint])

        pii_findings = [f for f in findings if "PII Exposed" in f.title]
        sensitive_findings = [f for f in findings if "Sensitive Fields" in f.title]

        assert pii_findings == [], (
            "PII check should be skipped when accounts=None, "
            f"but got: {[f.title for f in pii_findings]}"
        )
        assert sensitive_findings == [], (
            "Sensitive-field check should be skipped when accounts=None, "
            f"but got: {[f.title for f in sensitive_findings]}"
        )
