"""Tests for IDORTester — IDOR vulnerability detection."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import (
    Endpoint,
    IDORConfig,
    ResourceFamily,
    TestAccount,
)
from securepro.testers.idor_tester import IDORTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_tester(
    base_url: str = "https://example.com",
    idor_config: IDORConfig | None = None,
) -> IDORTester:
    """Instantiate an IDORTester backed by a mock httpx.Client with two test accounts."""
    mock_client = MagicMock(spec=httpx.Client)
    accounts = [
        TestAccount(username="userA", password="passA", token="tokenA"),
        TestAccount(username="userB", password="passB", token="tokenB"),
    ]
    return IDORTester(
        base_url=base_url,
        client=mock_client,
        accounts=accounts,
        idor_config=idor_config or IDORConfig(),
    )


def make_response(status_code: int, json_body: dict | None = None, location: str | None = None) -> MagicMock:
    """Return a MagicMock that looks like an httpx.Response."""
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.json.return_value = json_body if json_body is not None else {}
    headers: dict[str, str] = {}
    if location is not None:
        headers["Location"] = location
    mock_resp.headers = headers
    return mock_resp


def make_endpoint(path: str, method: str, auth_required: bool = False) -> Endpoint:
    """Return an Endpoint with the given path and method."""
    return Endpoint(path=path, method=method, auth_required=auth_required)


def make_family(
    base_path: str,
    create_path: str | None = None,
    read_path: str | None = None,
    update_path: str | None = None,
    delete_path: str | None = None,
) -> ResourceFamily:
    """Build a ResourceFamily for use in cross-user access tests."""
    return ResourceFamily(
        base_path=base_path,
        create=make_endpoint(create_path, "POST") if create_path else None,
        read=make_endpoint(read_path, "GET") if read_path else None,
        update=make_endpoint(update_path, "PUT") if update_path else None,
        delete=make_endpoint(delete_path, "DELETE") if delete_path else None,
    )


# ── Test class ─────────────────────────────────────────────────────────────────


class TestIDORTester:
    """Unit tests for IDORTester."""

    # ── Auto-detection / _group_into_families ─────────────────────────────────

    def test_auto_detection_identifies_resource_families(self):
        """_group_into_families returns 2 families (posts and comments) from a
        mixed endpoint list; each family has the correct create/read/delete endpoints.
        """
        endpoints = [
            make_endpoint("/api/posts", "POST"),
            make_endpoint("/api/posts/{id}", "GET"),
            make_endpoint("/api/posts/{id}", "DELETE"),
            make_endpoint("/api/users", "GET"),
            make_endpoint("/api/comments", "POST"),
            make_endpoint("/api/comments/{id}", "GET"),
        ]

        families = IDORTester._group_into_families(endpoints)

        # Only posts and comments qualify (both have a create + at least one param endpoint)
        assert len(families) == 2

        family_map = {f.base_path: f for f in families}

        assert "/api/posts" in family_map
        posts = family_map["/api/posts"]
        assert posts.create is not None
        assert posts.create.method.upper() == "POST"
        assert posts.read is not None
        assert posts.read.path == "/api/posts/{id}"
        assert posts.delete is not None
        assert posts.delete.path == "/api/posts/{id}"

        assert "/api/comments" in family_map
        comments = family_map["/api/comments"]
        assert comments.create is not None
        assert comments.create.method.upper() == "POST"
        assert comments.read is not None
        assert comments.read.path == "/api/comments/{id}"

    def test_auto_detection_skips_no_param_endpoints(self):
        """_is_resource_endpoint returns False for endpoints with no path parameters."""
        no_param_endpoints = [
            make_endpoint("/api/users", "GET"),
            make_endpoint("/api/auth/login", "POST"),
        ]

        for endpoint in no_param_endpoints:
            assert IDORTester._is_resource_endpoint(endpoint) is False

    # ── ID extraction ─────────────────────────────────────────────────────────

    def test_id_extraction_from_body_id_field(self):
        """_extract_id returns the 'id' field value from a JSON response body."""
        response = make_response(201, json_body={"id": "abc123", "name": "test"})
        result = IDORTester._extract_id(response)
        assert result == "abc123"

    def test_id_extraction_from_body_underscore_id(self):
        """_extract_id returns the '_id' field value from a JSON response body."""
        response = make_response(201, json_body={"_id": "xyz789"})
        result = IDORTester._extract_id(response)
        assert result == "xyz789"

    def test_id_extraction_from_location_header(self):
        """_extract_id falls back to the last path segment of the Location header
        when no recognised ID field is present in the JSON body.
        """
        response = make_response(
            201,
            json_body={"name": "no id field here"},
            location="/api/posts/post-99",
        )
        result = IDORTester._extract_id(response)
        assert result == "post-99"

    # ── Cross-user access — findings produced ─────────────────────────────────

    def test_cross_user_read_returns_high_finding(self):
        """_test_cross_user_access returns a Finding with severity='high' when
        the cross-user GET returns 200.
        """
        tester = make_tester()
        family = make_family(
            "/api/posts",
            create_path="/api/posts",
            read_path="/api/posts/{id}",
        )

        def fake_request(method, url, **kwargs):
            return make_response(200, json_body={})

        with patch.object(tester, "_request", side_effect=fake_request):
            findings = tester._test_cross_user_access(family, "res1")

        assert len(findings) == 1
        assert findings[0].severity == "high"

    def test_cross_user_update_returns_critical_finding(self):
        """_test_cross_user_access returns a Finding with severity='critical' when
        the cross-user PUT returns 200.
        """
        tester = make_tester()
        family = make_family(
            "/api/posts",
            create_path="/api/posts",
            update_path="/api/posts/{id}",
        )

        def fake_request(method, url, **kwargs):
            return make_response(200, json_body={})

        with patch.object(tester, "_request", side_effect=fake_request):
            findings = tester._test_cross_user_access(family, "res1")

        assert len(findings) == 1
        assert findings[0].severity == "critical"

    def test_cross_user_delete_returns_critical_finding(self):
        """_test_cross_user_access returns a Finding with severity='critical' when
        the cross-user DELETE returns 200.
        """
        tester = make_tester()
        family = make_family(
            "/api/posts",
            create_path="/api/posts",
            delete_path="/api/posts/{id}",
        )

        def fake_request(method, url, **kwargs):
            return make_response(200, json_body={})

        with patch.object(tester, "_request", side_effect=fake_request):
            findings = tester._test_cross_user_access(family, "res1")

        assert len(findings) == 1
        assert findings[0].severity == "critical"

    # ── Cross-user access — no finding produced ───────────────────────────────

    def test_cross_user_403_returns_no_finding(self):
        """_test_cross_user_access returns an empty list when the server responds
        with 403 Forbidden (correct access-control behaviour).
        """
        tester = make_tester()
        family = make_family(
            "/api/posts",
            create_path="/api/posts",
            read_path="/api/posts/{id}",
            update_path="/api/posts/{id}",
            delete_path="/api/posts/{id}",
        )

        def fake_request(method, url, **kwargs):
            return make_response(403)

        with patch.object(tester, "_request", side_effect=fake_request):
            findings = tester._test_cross_user_access(family, "res1")

        assert findings == []

    def test_cross_user_404_returns_no_finding(self):
        """_test_cross_user_access returns an empty list when the server responds
        with 404 Not Found (correct access-control behaviour).
        """
        tester = make_tester()
        family = make_family(
            "/api/posts",
            create_path="/api/posts",
            read_path="/api/posts/{id}",
            update_path="/api/posts/{id}",
            delete_path="/api/posts/{id}",
        )

        def fake_request(method, url, **kwargs):
            return make_response(404)

        with patch.object(tester, "_request", side_effect=fake_request):
            findings = tester._test_cross_user_access(family, "res1")

        assert findings == []
