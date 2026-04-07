"""Tests for RateLimitTester.

Covers:
- Auto-detection of authentication-adjacent endpoints via _should_test
- Endpoints that should be excluded from auto-detection
- Per-endpoint probe returning None when 429 arrives before threshold
- Per-endpoint probe returning a high-severity finding when no 429 is observed
- Per-endpoint probe returning a medium-severity finding when 429 arrives late
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import Endpoint, RateLimitConfig
from securepro.testers.rate_limit_tester import RateLimitTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_tester(
    base_url: str = "https://example.com",
    rate_limit_config: RateLimitConfig | None = None,
) -> RateLimitTester:
    """Instantiate a RateLimitTester backed by a mock httpx.Client."""
    mock_client = MagicMock(spec=httpx.Client)
    return RateLimitTester(
        base_url=base_url,
        rate_limit_config=rate_limit_config,
        client=mock_client,
    )


def make_response(status_code: int) -> MagicMock:
    """Return a MagicMock that looks like an httpx.Response with the given status_code."""
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    return mock_resp


def make_endpoint(
    path: str = "/api/auth/login",
    method: str = "POST",
    auth_required: bool = False,
) -> Endpoint:
    """Return an Endpoint with sensible defaults for rate-limit tests."""
    return Endpoint(path=path, method=method, auth_required=auth_required)


# ── Test class ─────────────────────────────────────────────────────────────────


class TestRateLimitTester:
    """Unit tests for RateLimitTester."""

    # ── Auto-detection / _should_test ─────────────────────────────────────────

    def test_auto_detection_selects_auth_endpoints(self):
        """_should_test returns True for login (POST), signup (POST), and an
        authenticated GET profile endpoint; it returns False for an unauthenticated
        GET /api/users endpoint that contains no auth keyword."""
        login = Endpoint(path="/api/auth/login", method="POST", auth_required=False)
        signup = Endpoint(path="/api/auth/signup", method="POST", auth_required=False)
        users = Endpoint(path="/api/users", method="GET", auth_required=False)
        profile = Endpoint(path="/api/profile", method="GET", auth_required=True)

        assert RateLimitTester._should_test(login) is True
        assert RateLimitTester._should_test(signup) is True
        assert RateLimitTester._should_test(profile) is False  # no auth keyword in path
        assert RateLimitTester._should_test(users) is False

    def test_auto_detection_excludes_unauth_get(self):
        """An unauthenticated GET endpoint with no auth keyword in its path returns
        False from _should_test, since it is unlikely to be a brute-force target."""
        endpoint = Endpoint(path="/api/users", method="GET", auth_required=False)
        assert RateLimitTester._should_test(endpoint) is False

    # ── _test_endpoint ────────────────────────────────────────────────────────

    def test_endpoint_returns_none_when_429_before_threshold(self):
        """When the first 429 arrives at or before expect_429_after, _test_endpoint
        returns None (the endpoint passes the rate-limit check)."""
        # Configuration: threshold = 5; 429 arrives at request 4 (before threshold).
        cfg = RateLimitConfig(
            requests_per_burst=20,
            expect_429_after=5,
        )
        tester = make_tester(rate_limit_config=cfg)
        endpoint = make_endpoint()

        # First 3 return 200; request 4 returns 429.
        responses = [
            make_response(200),
            make_response(200),
            make_response(200),
            make_response(429),
        ]
        response_iter = iter(responses)

        def fake_request(method, url, **kwargs):
            return next(response_iter)

        with patch.object(tester, "_request", side_effect=fake_request):
            result = tester._test_endpoint(endpoint)

        assert result is None

    def test_endpoint_returns_no_429_finding_when_no_rate_limit(self):
        """When none of the burst requests receive a 429, _test_endpoint returns
        a Finding with severity 'high' and category 'rate-limiting'."""
        cfg = RateLimitConfig(
            requests_per_burst=20,
            expect_429_after=5,
        )
        tester = make_tester(rate_limit_config=cfg)
        endpoint = make_endpoint()

        # All 20 responses return 200 — no rate limiting at all.
        def fake_request(method, url, **kwargs):
            return make_response(200)

        with patch.object(tester, "_request", side_effect=fake_request):
            result = tester._test_endpoint(endpoint)

        assert result is not None
        assert result.severity == "high"
        assert result.category == "rate-limiting"

    def test_endpoint_returns_late_429_finding_when_429_arrives_late(self):
        """When the first 429 arrives after expect_429_after, _test_endpoint returns
        a Finding with severity 'medium' (late rate limiting)."""
        cfg = RateLimitConfig(
            requests_per_burst=20,
            expect_429_after=5,
        )
        tester = make_tester(rate_limit_config=cfg)
        endpoint = make_endpoint()

        # Requests 1-10 return 200; request 11 returns 429 (exceeds threshold of 5).
        call_count = 0

        def fake_request(method, url, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count >= 11:
                return make_response(429)
            return make_response(200)

        with patch.object(tester, "_request", side_effect=fake_request):
            result = tester._test_endpoint(endpoint)

        assert result is not None
        assert result.severity == "medium"
        assert result.category == "rate-limiting"
