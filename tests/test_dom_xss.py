"""Tests for DOMXSSTester — DOM-based XSS detection."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from securepro.models import DOMXSSConfig, Endpoint, Finding
from securepro.testers.dom_xss_tester import DOMXSSTester


# ── Helpers ────────────────────────────────────────────────────────────────────


def make_tester(
    base_url: str = "https://example.com",
    dom_xss_config: DOMXSSConfig | None = None,
    playwright_available: bool = True,
) -> DOMXSSTester:
    """Instantiate a DOMXSSTester with a mock httpx.Client.

    _check_playwright is patched so Playwright does not need to be installed.
    """
    mock_client = MagicMock(spec=httpx.Client)
    with patch.object(DOMXSSTester, "_check_playwright", return_value=playwright_available):
        tester = DOMXSSTester(
            base_url=base_url,
            client=mock_client,
            accounts=None,
            dom_xss_config=dom_xss_config or DOMXSSConfig(enabled=True),
        )
    return tester


def make_endpoint(
    path: str = "/search",
    method: str = "GET",
    description: str = "",
) -> Endpoint:
    """Return an Endpoint with the given path, method, and description."""
    return Endpoint(path=path, method=method, description=description)


# ── TestDOMXSSTester ───────────────────────────────────────────────────────────


class TestDOMXSSTester:
    """Unit tests for DOMXSSTester detection logic."""

    def test_select_targets_finds_searchable_endpoints(self):
        """_select_targets returns only GET endpoints with injectable param patterns."""
        tester = make_tester()
        endpoints = [
            make_endpoint("/search", "GET", "search page"),
            make_endpoint("/users", "GET", "list users"),
            make_endpoint("/api/data", "POST", "submit data"),
        ]
        targets = tester._select_targets(endpoints)

        # Only /search matches: GET method + "search" in description
        assert len(targets) == 1
        assert targets[0].path == "/search"

    def test_run_returns_empty_when_disabled(self):
        """run() returns [] immediately when dom_xss.enabled is False."""
        tester = make_tester(dom_xss_config=DOMXSSConfig(enabled=False))
        endpoints = [make_endpoint("/search", "GET", "search page")]

        result = tester.run(endpoints)

        assert result == []

    def test_run_returns_empty_when_playwright_missing(self):
        """run() returns [] when _playwright_available is False even if enabled=True."""
        tester = make_tester(
            dom_xss_config=DOMXSSConfig(enabled=True),
            playwright_available=False,
        )
        tester._playwright_available = False
        endpoints = [make_endpoint("/search", "GET", "search page")]

        result = tester.run(endpoints)

        assert result == []

    def test_high_severity_when_js_executes(self):
        """_test_endpoint returns a 'high' Finding when window.__securepro_xss is True."""
        tester = make_tester(dom_xss_config=DOMXSSConfig(enabled=True, browser="chromium"))
        endpoint = make_endpoint("/search", "GET", "search page")
        semaphore = asyncio.Semaphore(3)

        # Build mock playwright browser chain
        mock_page = AsyncMock()
        mock_page.goto = AsyncMock()
        mock_page.evaluate = AsyncMock(return_value=True)   # JS executed
        mock_page.query_selector = AsyncMock(return_value=None)

        mock_browser = AsyncMock()
        mock_browser.new_page = AsyncMock(return_value=mock_page)
        mock_browser.close = AsyncMock()

        mock_browser_launcher = AsyncMock()
        mock_browser_launcher.launch = AsyncMock(return_value=mock_browser)

        mock_pw = AsyncMock()
        mock_pw.chromium = mock_browser_launcher
        mock_pw.__aenter__ = AsyncMock(return_value=mock_pw)
        mock_pw.__aexit__ = AsyncMock(return_value=False)

        with patch(
            "securepro.testers.dom_xss_tester.async_playwright",
            return_value=mock_pw,
        ):
            finding = asyncio.run(tester._test_endpoint(endpoint, semaphore))

        assert finding is not None
        assert isinstance(finding, Finding)
        assert finding.severity == "high"

    def test_medium_severity_when_dom_injected_no_js(self):
        """_test_endpoint returns a 'medium' Finding when DOM element injected but JS did not fire."""
        tester = make_tester(dom_xss_config=DOMXSSConfig(enabled=True, browser="chromium"))
        endpoint = make_endpoint("/search", "GET", "search page")
        semaphore = asyncio.Semaphore(3)

        mock_element = MagicMock()  # non-None element found in DOM

        mock_page = AsyncMock()
        mock_page.goto = AsyncMock()
        mock_page.evaluate = AsyncMock(return_value=False)         # JS did NOT execute
        mock_page.query_selector = AsyncMock(return_value=mock_element)  # element found

        mock_browser = AsyncMock()
        mock_browser.new_page = AsyncMock(return_value=mock_page)
        mock_browser.close = AsyncMock()

        mock_browser_launcher = AsyncMock()
        mock_browser_launcher.launch = AsyncMock(return_value=mock_browser)

        mock_pw = AsyncMock()
        mock_pw.chromium = mock_browser_launcher
        mock_pw.__aenter__ = AsyncMock(return_value=mock_pw)
        mock_pw.__aexit__ = AsyncMock(return_value=False)

        with patch(
            "securepro.testers.dom_xss_tester.async_playwright",
            return_value=mock_pw,
        ):
            finding = asyncio.run(tester._test_endpoint(endpoint, semaphore))

        assert finding is not None
        assert isinstance(finding, Finding)
        assert finding.severity == "medium"

    def test_none_when_clean_page(self):
        """_test_endpoint returns None when neither JS execution nor DOM injection is detected."""
        tester = make_tester(dom_xss_config=DOMXSSConfig(enabled=True, browser="chromium"))
        endpoint = make_endpoint("/search", "GET", "search page")
        semaphore = asyncio.Semaphore(3)

        mock_page = AsyncMock()
        mock_page.goto = AsyncMock()
        mock_page.evaluate = AsyncMock(return_value=False)   # no JS execution
        mock_page.query_selector = AsyncMock(return_value=None)  # no DOM element

        mock_browser = AsyncMock()
        mock_browser.new_page = AsyncMock(return_value=mock_page)
        mock_browser.close = AsyncMock()

        mock_browser_launcher = AsyncMock()
        mock_browser_launcher.launch = AsyncMock(return_value=mock_browser)

        mock_pw = AsyncMock()
        mock_pw.chromium = mock_browser_launcher
        mock_pw.__aenter__ = AsyncMock(return_value=mock_pw)
        mock_pw.__aexit__ = AsyncMock(return_value=False)

        with patch(
            "securepro.testers.dom_xss_tester.async_playwright",
            return_value=mock_pw,
        ):
            finding = asyncio.run(tester._test_endpoint(endpoint, semaphore))

        assert finding is None
