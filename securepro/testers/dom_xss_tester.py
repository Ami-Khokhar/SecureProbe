"""DOMXSSTester — detects DOM-based XSS vulnerabilities using a headless browser.

Playwright is an OPTIONAL dependency. Install with:
    pip install securepro[dom]
    playwright install chromium

If Playwright is not installed and dom_xss.enabled is True, a clear error is logged
and the tester is skipped (no exception raised).

Detection signals:
  - JS execution: window.__securepro_xss set to true → severity High
  - DOM injection without JS execution: marker element in DOM → severity Medium
  - Clean page: no finding
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import TYPE_CHECKING
from urllib.parse import quote

from ..models import DOMXSSConfig, Endpoint, Finding, ReproductionStep
from .base_tester import BaseTester

if TYPE_CHECKING:
    import httpx

logger = logging.getLogger(__name__)

# Query params that suggest injectable inputs
DOM_XSS_PARAM_PATTERNS: list[str] = [
    "q", "query", "search", "redirect", "url", "next",
    "return", "ref", "page", "r", "to", "goto", "target",
]


class DOMXSSTester(BaseTester):
    """Tester that uses a headless browser (Playwright) to detect DOM-based XSS.

    The tester selects GET endpoints whose path or description contains common
    injectable parameter names, injects a probe payload via a query parameter,
    and then inspects the rendered DOM for evidence of HTML injection or
    JavaScript execution.

    Playwright is an optional dependency — if it is not installed the tester
    logs a clear error and returns an empty findings list without raising.
    """

    def __init__(
        self,
        base_url: str,
        client: "httpx.Client",
        accounts=None,
        auth_config=None,
        dom_xss_config: DOMXSSConfig | None = None,
    ) -> None:
        """Initialise the DOMXSSTester.

        Args:
            base_url: The base URL of the application under test.
            client: A shared httpx.Client instance (used by the base class).
            accounts: Optional list of TestAccount objects for authenticated tests.
            auth_config: Optional auth configuration for pre-existing tokens.
            dom_xss_config: DOM XSS tester configuration; defaults to DOMXSSConfig().
        """
        super().__init__(base_url, client, accounts, auth_config=auth_config)
        self.dom_xss_config: DOMXSSConfig = dom_xss_config or DOMXSSConfig()
        self._playwright_available: bool = self._check_playwright()

    # ── Playwright availability ───────────────────────────────────────────────

    def _check_playwright(self) -> bool:
        """Return True if playwright is installed, False otherwise."""
        try:
            import playwright  # noqa: F401
            return True
        except ImportError:
            return False

    # ── Target selection ──────────────────────────────────────────────────────

    def _select_targets(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        """Return the subset of *endpoints* likely to be injectable via the URL.

        An endpoint is selected when ALL of the following hold:
          - The HTTP method is ``GET``.
          - At least one entry from :data:`DOM_XSS_PARAM_PATTERNS` appears in
            the endpoint's path (including path segments) or description.

        Args:
            endpoints: Full list of discovered/configured endpoints.

        Returns:
            Filtered list of endpoints worth probing for DOM XSS.
        """
        targets: list[Endpoint] = []
        for ep in endpoints:
            if ep.method.upper() != "GET":
                continue
            path_lower = ep.path.lower()
            desc_lower = ep.description.lower()
            for pattern in DOM_XSS_PARAM_PATTERNS:
                if pattern in path_lower or pattern in desc_lower:
                    targets.append(ep)
                    break
        return targets

    # ── URL building ──────────────────────────────────────────────────────────

    def _build_probe_url(self, endpoint: Endpoint, payload: str) -> str:
        """Construct a test URL by appending *payload* to a query parameter.

        The method tries each entry in :data:`DOM_XSS_PARAM_PATTERNS` in order
        and uses the first one whose name appears in the endpoint's description
        or path.  When no named parameter can be matched the fallback parameter
        ``q`` is used.

        The payload is percent-encoded so that it is transported safely as a
        query-string value.

        Args:
            endpoint: The endpoint to probe.
            payload: The raw HTML/JS probe string.

        Returns:
            A fully-qualified URL string with the payload embedded.
        """
        path_lower = endpoint.path.lower()
        desc_lower = endpoint.description.lower()

        chosen_param = "q"  # fallback
        for pattern in DOM_XSS_PARAM_PATTERNS:
            if pattern in path_lower or pattern in desc_lower:
                chosen_param = pattern
                break

        encoded_payload = quote(payload, safe="")

        # If the endpoint path already contains a query string, append with &
        separator = "&" if "?" in endpoint.path else "?"
        return f"{self.base_url}{endpoint.path}{separator}{chosen_param}={encoded_payload}"

    # ── Per-endpoint async test ───────────────────────────────────────────────

    async def _test_endpoint(
        self, endpoint: Endpoint, semaphore: asyncio.Semaphore
    ) -> Finding | None:
        """Test a single endpoint for DOM XSS using a headless browser.

        Acquires *semaphore* before launching a browser session so that at most
        ``N`` concurrent sessions run at any time (caller controls ``N``).

        Args:
            endpoint: The endpoint to probe.
            semaphore: Concurrency limiter shared across all tasks.

        Returns:
            A :class:`~securepro.models.Finding` on detection, ``None`` otherwise.
        """
        async with semaphore:
            try:
                from playwright.async_api import async_playwright
            except ImportError:
                return None

            probe_id = f"securepro-{uuid.uuid4().hex[:8]}"
            # Inert marker — sets window.__securepro_xss = true on error,
            # but the onerror is inert since src=x won't execute arbitrary JS
            # Use a simple reflected probe
            marker_payload = (
                f'<img src=x id="{probe_id}" onerror="window.__securepro_xss=true">'
            )

            # Build test URL by appending the payload to a known query param
            test_url = self._build_probe_url(endpoint, marker_payload)

            timeout_ms = self.dom_xss_config.timeout_ms
            browser_type = self.dom_xss_config.browser

            try:
                async with async_playwright() as pw:
                    # Select browser
                    if browser_type == "firefox":
                        browser_launcher = pw.firefox
                    elif browser_type == "webkit":
                        browser_launcher = pw.webkit
                    else:
                        browser_launcher = pw.chromium

                    browser = await browser_launcher.launch(headless=True)
                    try:
                        page = await browser.new_page()

                        # Navigate, wait for network idle
                        try:
                            await page.goto(
                                test_url,
                                timeout=timeout_ms,
                                wait_until="networkidle",
                            )
                        except Exception:
                            # Try with just domcontentloaded on timeout
                            try:
                                await page.goto(
                                    test_url,
                                    timeout=timeout_ms,
                                    wait_until="domcontentloaded",
                                )
                            except Exception as nav_exc:
                                logger.warning(
                                    "DOMXSSTester: navigation failed for %s: %s",
                                    test_url,
                                    nav_exc,
                                )
                                return None

                        # Signal 1: JS execution
                        js_executed = False
                        try:
                            js_executed = await page.evaluate(
                                "() => window.__securepro_xss === true"
                            )
                        except Exception:
                            pass

                        # Signal 2: DOM injection (marker element exists unescaped)
                        dom_injected = False
                        try:
                            element = await page.query_selector(
                                f'img[id="{probe_id}"]'
                            )
                            dom_injected = element is not None
                        except Exception:
                            pass

                        if js_executed:
                            return Finding(
                                title="DOM-Based XSS — JavaScript Execution",
                                severity="high",
                                category="injection",
                                affected_endpoint=f"{endpoint.method} {endpoint.path}",
                                description=(
                                    f"DOM-based XSS was confirmed on {endpoint.path}. "
                                    f"The injected payload executed JavaScript in the browser context "
                                    f"(window.__securepro_xss was set to true)."
                                ),
                                reproduction=ReproductionStep(
                                    method="GET",
                                    url=test_url,
                                    headers={},
                                    body=None,
                                    expected_result="Payload rendered inert / HTML-escaped",
                                    actual_result="JavaScript executed — window.__securepro_xss=true",
                                ),
                                recommendation=(
                                    "Sanitise and encode all user-supplied data before inserting into the DOM. "
                                    "Use textContent instead of innerHTML. Implement a strict Content-Security-Policy."
                                ),
                            )
                        elif dom_injected:
                            return Finding(
                                title="DOM-Based XSS — Unescaped HTML Injection",
                                severity="medium",
                                category="injection",
                                affected_endpoint=f"{endpoint.method} {endpoint.path}",
                                description=(
                                    f"The endpoint {endpoint.path} reflected the test payload into the DOM "
                                    f"without HTML encoding. No JavaScript execution was detected, but the "
                                    f"injection point could be exploited with a more targeted payload."
                                ),
                                reproduction=ReproductionStep(
                                    method="GET",
                                    url=test_url,
                                    headers={},
                                    body=None,
                                    expected_result="Payload HTML-escaped in page source",
                                    actual_result=f"img element with id={probe_id!r} found in DOM unescaped",
                                ),
                                recommendation=(
                                    "HTML-encode all user-controlled data before rendering in the DOM. "
                                    "Use a security-focused HTML sanitisation library."
                                ),
                            )
                        return None

                    finally:
                        await browser.close()

            except Exception as exc:
                logger.warning(
                    "DOMXSSTester: browser error on %s: %s", test_url, exc
                )
                # Retry once on browser crash
                try:
                    from playwright.async_api import async_playwright as ap2

                    async with ap2() as pw2:
                        b2 = await (
                            pw2.chromium
                            if browser_type != "firefox"
                            else pw2.firefox
                        ).launch(headless=True)
                        try:
                            page2 = await b2.new_page()
                            await page2.goto(
                                test_url,
                                timeout=timeout_ms,
                                wait_until="domcontentloaded",
                            )
                            js_exec2 = await page2.evaluate(
                                "() => window.__securepro_xss === true"
                            )
                            return (
                                None
                                if not js_exec2
                                else Finding(
                                    title="DOM-Based XSS — JavaScript Execution",
                                    severity="high",
                                    category="injection",
                                    affected_endpoint=f"{endpoint.method} {endpoint.path}",
                                    description="DOM XSS confirmed on retry after browser crash.",
                                    reproduction=ReproductionStep(
                                        "GET", test_url, {}, None, "Payload inert", "JS executed"
                                    ),
                                    recommendation="Sanitise all user input before DOM insertion.",
                                )
                            )
                        finally:
                            await b2.close()
                except Exception:
                    logger.warning(
                        "DOMXSSTester: retry also failed for %s — skipping", test_url
                    )
                    return None

    # ── Async runner ──────────────────────────────────────────────────────────

    async def _run_async(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run all endpoint tests concurrently, capped at 3 simultaneous sessions.

        Args:
            endpoints: Full list of endpoints; target selection is performed here.

        Returns:
            List of findings from all tested endpoints.
        """
        semaphore = asyncio.Semaphore(3)
        targets = self._select_targets(endpoints)
        if not targets:
            return []
        tasks = [self._test_endpoint(ep, semaphore) for ep in targets]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        findings: list[Finding] = []
        for r in results:
            if isinstance(r, Finding):
                findings.append(r)
            elif isinstance(r, Exception):
                logger.warning("DOMXSSTester: async task raised: %s", r)
        return findings

    # ── Synchronous entry point ───────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Synchronous entry point — bridges to the async implementation.

        Returns an empty list without raising when:
          - ``dom_xss.enabled`` is ``False`` in config, or
          - Playwright is not installed.

        Args:
            endpoints: Endpoints to scan for DOM-based XSS.

        Returns:
            List of :class:`~securepro.models.Finding` objects, possibly empty.
        """
        if not self.dom_xss_config.enabled:
            logger.debug("DOMXSSTester: disabled in config.")
            return []

        if not self._playwright_available:
            logger.error(
                "DOMXSSTester: dom_xss.enabled=True but Playwright is not installed. "
                "Install with: pip install securepro[dom] && playwright install chromium"
            )
            return []

        try:
            return asyncio.run(self._run_async(endpoints))
        except Exception as exc:
            logger.error("DOMXSSTester: async runner failed: %s", exc)
            return []
