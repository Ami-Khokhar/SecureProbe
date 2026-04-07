"""Tests for BlindSQLTester — boolean-based blind SQL injection detection."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from securepro.models import Endpoint, InjectionConfig, BlindSQLConfig
from securepro.testers.blind_sql_tester import BlindSQLTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_tester(
    base_url: str = "https://example.com",
    no_signal_endpoints: list[str] | None = None,
    injection_config: InjectionConfig | None = None,
) -> BlindSQLTester:
    """Instantiate a BlindSQLTester backed by a mock httpx.Client."""
    mock_client = MagicMock(spec=httpx.Client)
    return BlindSQLTester(
        base_url=base_url,
        client=mock_client,
        accounts=None,
        no_signal_endpoints=no_signal_endpoints,
        injection_config=injection_config or InjectionConfig(),
    )


def make_endpoint(path: str = "/api/login", method: str = "POST") -> Endpoint:
    """Return an Endpoint with the given path and method."""
    return Endpoint(path=path, method=method)


def make_response(status_code: int = 200, content: bytes = b"x" * 100) -> MagicMock:
    """Return a MagicMock that looks like an httpx.Response."""
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = status_code
    mock_resp.content = content
    return mock_resp


# ── TestBlindSQLTester ─────────────────────────────────────────────────────────


class TestBlindSQLTester:
    """Unit tests for BlindSQLTester detection logic."""

    def test_evaluate_pair_true_when_conditions_met(self):
        """TRUE lengths match baseline, FALSE lengths differ — _evaluate_pair returns True."""
        tester = make_tester()
        # true_lengths close to baseline=100 (within tolerance=50)
        # false_lengths far from baseline=100 (> tolerance=50)
        result = tester._evaluate_pair(
            true_lengths=[100, 101, 99],
            false_lengths=[200, 201, 199],
            baseline_length=100,
        )
        assert result is True

    def test_evaluate_pair_false_when_both_match_baseline(self):
        """Both TRUE and FALSE lengths match baseline — _evaluate_pair returns False.

        The false group (102, 101, 100) has a median of 101, which is within the
        50-byte tolerance of baseline=100, so false_differs_from_baseline is False.
        """
        tester = make_tester()
        result = tester._evaluate_pair(
            true_lengths=[100, 100, 100],
            false_lengths=[102, 101, 100],
            baseline_length=100,
        )
        assert result is False

    def test_evaluate_pair_false_on_noisy_responses(self):
        """Spread > 200 in true group triggers noise guard — _evaluate_pair returns False."""
        tester = make_tester()
        # true_lengths: max(250) - min(50) = 200, which is NOT > 200, adjust to ensure >200
        result = tester._evaluate_pair(
            true_lengths=[50, 150, 251],   # spread = 251 - 50 = 201 > 200
            false_lengths=[200, 201, 202],
            baseline_length=100,
        )
        assert result is False

    def test_is_vulnerable_requires_majority_pairs(self):
        """_is_vulnerable returns False when fewer than majority of pairs confirm.

        BOOLEAN_PAIRS has 4 entries, so majority threshold = 4//2 + 1 = 3.
        We arrange _send_probe to only produce a confirming result for 1 pair.
        """
        tester = make_tester()
        endpoint = make_endpoint("/api/login", "POST")
        baseline = (200, 100)

        call_count = [0]

        def fake_send_probe(ep, payload):
            call_count[0] += 1
            # First two calls (pair 1: true + false) → confirming result
            if call_count[0] <= 2:
                # true payload: lengths near baseline; false payload: lengths far
                if call_count[0] == 1:
                    return [100, 100, 100, 100, 100]  # true lengths, near baseline
                else:
                    return [200, 200, 200, 200, 200]  # false lengths, far from baseline
            # All remaining pairs → None (skipped / network failure)
            return None

        with patch.object(tester, "_send_probe", side_effect=fake_send_probe):
            result = tester._is_vulnerable(endpoint, baseline)

        assert result is False

    def test_only_tests_no_signal_endpoints(self):
        """run() only calls _is_vulnerable for endpoints in no_signal_endpoints."""
        tester = make_tester(
            no_signal_endpoints=["/api/login"],
        )
        endpoints = [
            make_endpoint("/api/login", "POST"),
            make_endpoint("/api/users", "GET"),
        ]

        with patch.object(tester, "_measure_baseline", return_value=(200, 100)) as mock_baseline:
            with patch.object(tester, "_is_vulnerable", return_value=False) as mock_vuln:
                tester.run(endpoints)

        # _is_vulnerable should only be called once — for /api/login, not /api/users
        assert mock_vuln.call_count == 1
        called_endpoint = mock_vuln.call_args[0][0]
        assert called_endpoint.path == "/api/login"
