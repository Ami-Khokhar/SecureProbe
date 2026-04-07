"""Tests for SecondOrderTester — second-order injection detection."""

from __future__ import annotations

from unittest.mock import MagicMock, patch, call

import httpx
import pytest

from securepro.models import (
    Endpoint,
    InjectionConfig,
    SecondOrderConfig,
    ResourceFamily,
    TestAccount,
    Finding,
)
from securepro.testers.second_order_tester import SecondOrderTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_tester(
    base_url: str = "https://example.com",
    injection_config: InjectionConfig | None = None,
    accounts: list | None = None,
) -> SecondOrderTester:
    """Instantiate a SecondOrderTester with a mock httpx.Client and no LLM."""
    mock_client = MagicMock(spec=httpx.Client)
    return SecondOrderTester(
        base_url=base_url,
        client=mock_client,
        accounts=accounts or [TestAccount(username="user_a", password="pw", token="tok_a")],
        llm_provider=None,
        injection_config=injection_config or InjectionConfig(),
    )


def make_response(status_code: int = 200, text: str = "") -> MagicMock:
    """Return a MagicMock that looks like an httpx.Response."""
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.text = text
    mock_resp.json.return_value = {}
    return mock_resp


def make_family(
    base_path: str = "/api/posts",
    with_delete: bool = True,
) -> ResourceFamily:
    """Return a ResourceFamily with create, read, and optionally delete endpoints."""
    create_ep = Endpoint(path="/api/posts", method="POST")
    read_ep = Endpoint(path="/api/posts/{id}", method="GET")
    delete_ep = Endpoint(path="/api/posts/{id}", method="DELETE") if with_delete else None
    return ResourceFamily(
        base_path=base_path,
        create=create_ep,
        read=read_ep,
        update=None,
        delete=delete_ep,
    )


# ── TestSecondOrderTester ──────────────────────────────────────────────────────


class TestSecondOrderTester:
    """Unit tests for SecondOrderTester detection logic."""

    def test_get_injectable_fields_identifies_correct_names(self):
        """_get_injectable_fields returns only keys that match SECOND_ORDER_FIELD_NAMES."""
        result = SecondOrderTester._get_injectable_fields(
            {"name": "test", "count": 1, "bio": "x"}
        )
        # "name" and "bio" are in SECOND_ORDER_FIELD_NAMES; "count" is not
        assert set(result) == {"name", "bio"}

    def test_run_skips_when_disabled(self):
        """run() returns [] without making any requests when second_order.enabled=False."""
        injection_config = InjectionConfig(
            second_order=SecondOrderConfig(enabled=False)
        )
        tester = make_tester(injection_config=injection_config)

        with patch.object(tester, "_request") as mock_request:
            result = tester.run([Endpoint(path="/api/posts", method="POST")])

        assert result == []
        mock_request.assert_not_called()

    def test_write_trigger_returns_finding_on_sql_signal(self):
        """_test_family emits a 'critical' Finding when trigger response contains SQL error."""
        tester = make_tester()
        family = make_family()

        write_resp = make_response(200, '{"id": "r1"}')
        trigger_resp = make_response(200, "You have an error in your SQL syntax near")

        # Patch _request: POST → write_resp, GET → trigger_resp, DELETE → 200
        delete_resp = make_response(200)

        def fake_request(method, url, **kwargs):
            if method == "POST":
                return write_resp
            if method == "GET":
                return trigger_resp
            if method == "DELETE":
                return delete_resp
            return None

        # Patch the ID extractor to return a known ID
        with patch.object(tester, "_request", side_effect=fake_request):
            with patch(
                "securepro.testers.second_order_tester.IDORTester._extract_id",
                return_value="r1",
            ):
                with patch(
                    "securepro.testers.second_order_tester.IDORTester._make_resource_url",
                    return_value="/api/posts/r1",
                ):
                    with patch.object(
                        tester._validator,
                        "filter",
                        return_value=(["'; DROP TABLE--"], []),
                    ):
                        with patch.object(
                            tester._validator,
                            "check_block_ratio",
                            return_value=False,
                        ):
                            findings = tester._test_family(family)

        assert len(findings) >= 1
        assert any(f.severity == "critical" for f in findings)

    def test_write_trigger_returns_none_on_clean_response(self):
        """_test_family returns no findings when trigger response body is clean."""
        tester = make_tester()
        family = make_family()

        write_resp = make_response(200, '{"id": "r1"}')
        trigger_resp = make_response(200, "Success")
        delete_resp = make_response(200)

        def fake_request(method, url, **kwargs):
            if method == "POST":
                return write_resp
            if method == "GET":
                return trigger_resp
            if method == "DELETE":
                return delete_resp
            return None

        with patch.object(tester, "_request", side_effect=fake_request):
            with patch(
                "securepro.testers.second_order_tester.IDORTester._extract_id",
                return_value="r1",
            ):
                with patch(
                    "securepro.testers.second_order_tester.IDORTester._make_resource_url",
                    return_value="/api/posts/r1",
                ):
                    with patch.object(
                        tester._validator,
                        "filter",
                        return_value=(["'; DROP TABLE--"], []),
                    ):
                        with patch.object(
                            tester._validator,
                            "check_block_ratio",
                            return_value=False,
                        ):
                            findings = tester._test_family(family)

        assert findings == []

    def test_cleanup_always_called(self):
        """DELETE is called regardless of whether a finding was produced."""
        tester = make_tester()
        family = make_family(with_delete=True)

        write_resp = make_response(200, '{"id": "r1"}')
        trigger_resp = make_response(200, "Success")  # clean — no finding
        delete_resp = make_response(200)

        request_calls = []

        def fake_request(method, url, **kwargs):
            request_calls.append(method)
            if method == "POST":
                return write_resp
            if method == "GET":
                return trigger_resp
            if method == "DELETE":
                return delete_resp
            return None

        with patch.object(tester, "_request", side_effect=fake_request):
            with patch(
                "securepro.testers.second_order_tester.IDORTester._extract_id",
                return_value="r1",
            ):
                with patch(
                    "securepro.testers.second_order_tester.IDORTester._make_resource_url",
                    return_value="/api/posts/r1",
                ):
                    with patch.object(
                        tester._validator,
                        "filter",
                        return_value=(["'; DROP TABLE--"], []),
                    ):
                        with patch.object(
                            tester._validator,
                            "check_block_ratio",
                            return_value=False,
                        ):
                            tester._test_family(family)

        # DELETE must have been called (cleanup is always performed)
        assert "DELETE" in request_calls
