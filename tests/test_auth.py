"""Tests for AuthTester.

Covers detection of:
- Unauthenticated access to auth-required endpoints
- JWT algorithm confusion (alg:none) acceptance
- Missing expiry claim in issued JWTs
- Base64url encode/decode and JWT payload decode helpers
- Early return when no accounts are configured
"""

from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import Endpoint, TestAccount
from securepro.testers.auth_tester import AuthTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_endpoint(
    path: str = "/api/protected",
    method: str = "GET",
    auth_required: bool = True,
) -> Endpoint:
    """Return an Endpoint with sensible defaults. auth_required=True by default."""
    return Endpoint(path=path, method=method, auth_required=auth_required)


def make_response(status_code: int = 200) -> MagicMock:
    """Return a MagicMock shaped like an httpx.Response with the given status code."""
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    return mock_resp


def _b64url_encode(data: bytes) -> str:
    """Encode *data* as a base64url string without padding (mirrors AuthTester helper)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_jwt(payload: dict, alg: str = "HS256") -> str:
    """Build a syntactically valid JWT with the given payload.

    The signature segment is a fixed stub (not cryptographically valid), which
    is sufficient because AuthTester reads the payload without verifying it.
    """
    header = {"alg": alg, "typ": "JWT"}
    encoded_header = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    stub_sig = _b64url_encode(b"\x00" * 32)
    return f"{encoded_header}.{encoded_payload}.{stub_sig}"


def make_tester(
    base_url: str = "https://example.com",
    accounts: list[TestAccount] | None = None,
) -> AuthTester:
    """Instantiate an AuthTester backed by a mock httpx.Client."""
    mock_client = MagicMock(spec=httpx.Client)
    # Prevent the rate-limit check from triggering real network calls by
    # making _client.post raise an exception so _check_rate_limiting_on_login
    # finds no reachable login endpoint and returns [].
    mock_client.post.side_effect = Exception("no network in tests")
    return AuthTester(base_url=base_url, client=mock_client, accounts=accounts)


# ── Test class ─────────────────────────────────────────────────────────────────


class TestAuthTester:
    """Unit tests for AuthTester."""

    # ── Unauthenticated access ────────────────────────────────────────────────

    def test_unprotected_endpoint_returns_200(self):
        """An auth-required endpoint that returns 200 without any token triggers a
        Critical 'Unauthenticated Access to Protected Endpoint' finding."""
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=make_jwt({"sub": "user_a", "exp": 9999999999}),
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        # _check_no_token_access calls _request; mock it to always return 200.
        with patch.object(tester, "_request", return_value=make_response(200)):
            findings = tester.run([endpoint])

        unauth_findings = [
            f for f in findings
            if "Unauthenticated Access" in f.title
        ]
        assert len(unauth_findings) >= 1
        assert unauth_findings[0].severity == "critical"

    def test_protected_endpoint_returns_401(self):
        """An auth-required endpoint that correctly returns 401 to unauthenticated requests
        produces no 'Unauthenticated Access' finding."""
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=make_jwt({"sub": "user_a", "exp": 9999999999}),
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        with patch.object(tester, "_request", return_value=make_response(401)):
            findings = tester.run([endpoint])

        unauth_findings = [
            f for f in findings
            if "Unauthenticated Access" in f.title
        ]
        assert unauth_findings == []

    # ── JWT alg:none ──────────────────────────────────────────────────────────

    def test_none_alg_accepted(self):
        """When the server accepts a JWT bearing alg:none, a Critical finding
        'JWT with alg:none Accepted' is produced."""
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=make_jwt({"sub": "user_a", "exp": 9999999999}),
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        # All _request calls return 200 so the alg:none check fires.
        with patch.object(tester, "_request", return_value=make_response(200)):
            findings = tester.run([endpoint])

        none_alg_findings = [f for f in findings if "alg:none" in f.title]
        assert len(none_alg_findings) >= 1
        assert none_alg_findings[0].severity == "critical"

    def test_none_alg_rejected(self):
        """When the server rejects a JWT bearing alg:none with 401, no 'alg:none'
        finding is produced."""
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=make_jwt({"sub": "user_a", "exp": 9999999999}),
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        # 401 means the server correctly rejected the token.
        with patch.object(tester, "_request", return_value=make_response(401)):
            findings = tester.run([endpoint])

        none_alg_findings = [f for f in findings if "alg:none" in f.title]
        assert none_alg_findings == []

    # ── Missing exp claim ─────────────────────────────────────────────────────

    def test_missing_exp_claim(self):
        """UserA's token that lacks an 'exp' field triggers a Medium severity
        'JWT Missing Expiry Claim' finding."""
        # JWT payload intentionally omits 'exp'.
        token_without_exp = make_jwt({"sub": "user_a", "iat": 1700000000})
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=token_without_exp,
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        # Use 401 so no other (unauth, none-alg, etc.) findings fire from HTTP checks.
        with patch.object(tester, "_request", return_value=make_response(401)):
            findings = tester.run([endpoint])

        exp_findings = [f for f in findings if "Missing Expiry Claim" in f.title]
        assert len(exp_findings) == 1
        assert exp_findings[0].severity == "medium"

    def test_exp_claim_present(self):
        """When UserA's token contains a valid 'exp' claim, no 'Missing Expiry Claim'
        finding is produced."""
        token_with_exp = make_jwt({"sub": "user_a", "exp": 9999999999, "iat": 1700000000})
        account = TestAccount(
            username="user_a",
            password="pass_a",
            token=token_with_exp,
        )
        tester = make_tester(accounts=[account])
        endpoint = make_endpoint(auth_required=True)

        with patch.object(tester, "_request", return_value=make_response(401)):
            findings = tester.run([endpoint])

        exp_findings = [f for f in findings if "Missing Expiry Claim" in f.title]
        assert exp_findings == []

    # ── JWT helper methods ────────────────────────────────────────────────────

    def test_jwt_helpers(self):
        """_base64url_encode and _base64url_decode are inverses of each other, and
        _decode_jwt_payload correctly extracts a known payload from a crafted JWT."""
        tester = make_tester()

        # Roundtrip test.
        original_bytes = b"Hello, SecureProbe! \x00\xff"
        encoded = tester._base64url_encode(original_bytes)
        # Encoded string must not contain padding characters.
        assert "=" not in encoded
        decoded = tester._base64url_decode(encoded)
        assert decoded == original_bytes

        # Known JWT payload decode test.
        known_payload = {"sub": "alice", "role": "admin", "exp": 9999999999}
        token = make_jwt(known_payload)
        decoded_payload = tester._decode_jwt_payload(token)
        assert decoded_payload is not None
        assert decoded_payload["sub"] == "alice"
        assert decoded_payload["role"] == "admin"
        assert decoded_payload["exp"] == 9999999999

        # A malformed (non-JWT) string returns None.
        assert tester._decode_jwt_payload("not.a.valid.jwt.token") is None
        assert tester._decode_jwt_payload("onlytwoparts") is None

    # ── No accounts ───────────────────────────────────────────────────────────

    def test_no_accounts_skips_all(self):
        """When accounts=None, AuthTester.run() returns an empty list immediately
        without making any HTTP requests."""
        tester = make_tester(accounts=None)
        endpoint = make_endpoint(auth_required=True)

        with patch.object(tester, "_request") as mock_req:
            findings = tester.run([endpoint])

        assert findings == []
        mock_req.assert_not_called()
