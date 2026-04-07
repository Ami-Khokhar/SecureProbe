"""BaseTester — abstract base class for all SecureProbe tester modules.

Concrete testers inherit from BaseTester and implement the `run()` method.
The base class provides shared HTTP helpers, rate-limiting, and retry logic
sourced from environment configuration.
"""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from urllib.parse import urlparse

import httpx
from rich.console import Console

from ..models import AuthConfig, Endpoint, Finding, TestAccount


class BaseTester(ABC):
    """Abstract base for all security tester modules.

    Subclasses must implement :meth:`run` and may call the helper methods
    provided here for making HTTP requests with configured delays/retries.

    Class-level request counter is shared across all tester instances so that
    the total number of live HTTP calls in a single run never exceeds
    ``MAX_REQUESTS_PER_RUN``.
    """

    MAX_REQUESTS_PER_RUN: int = 500
    _request_count: int = 0  # shared across all instances

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts: list[TestAccount] | None = None,
        auth_config: AuthConfig | None = None,
    ) -> None:
        self.base_url: str = base_url.rstrip("/")
        self.http: httpx.Client = client
        self.accounts: list[TestAccount] | None = accounts
        self.auth_config: AuthConfig | None = auth_config
        self.findings: list[Finding] = []
        self.console: Console = Console()

        # Tunables sourced from environment variables.
        self._delay_ms: int = int(os.getenv("SECUREPRO_REQUEST_DELAY_MS", "200"))
        self._max_retries: int = int(os.getenv("SECUREPRO_MAX_RETRIES", "2"))
        self._last_request_time: float = 0.0

    # ── Abstract interface ────────────────────────────────────────────────────

    @abstractmethod
    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Execute tests against *endpoints* and return any findings."""
        ...

    # ── HTTP helpers ──────────────────────────────────────────────────────────

    def _get(self, path: str, **kwargs) -> httpx.Response | None:
        """Issue a GET request to *base_url + path* with retry/delay logic."""
        url = self.base_url + path
        return self._request("GET", url, **kwargs)

    def _post(self, path: str, **kwargs) -> httpx.Response | None:
        """Issue a POST request to *base_url + path* with retry/delay logic."""
        url = self.base_url + path
        return self._request("POST", url, **kwargs)

    def _request(self, method: str, url: str, **kwargs) -> httpx.Response | None:
        """Wraps httpx with:

        - Minimum delay between requests (``SECUREPRO_REQUEST_DELAY_MS``).
        - Auto-retry on network errors (``SECUREPRO_MAX_RETRIES``).
        - Request count cap at ``MAX_REQUESTS_PER_RUN``.
        - Never follows redirects to different domains.
        - Logs each request/response at DEBUG level via ``rich``.

        Returns ``None`` on unrecoverable error or when the cap is reached.
        """
        # ── Cap check ────────────────────────────────────────────────────────
        if BaseTester._request_count >= BaseTester.MAX_REQUESTS_PER_RUN:
            self.console.log(
                f"[yellow][DEBUG] Request cap ({BaseTester.MAX_REQUESTS_PER_RUN}) reached — "
                "skipping further requests.[/yellow]"
            )
            return None

        # Prevent the caller from accidentally enabling redirects through kwargs.
        kwargs.setdefault("follow_redirects", False)

        attempt = 0
        last_exc: Exception | None = None

        while attempt <= self._max_retries:
            self._enforce_rate_limit()

            try:
                BaseTester._request_count += 1
                response: httpx.Response = self.http.request(method, url, **kwargs)
                self._last_request_time = time.monotonic()

                # ── Redirect domain check ─────────────────────────────────
                # httpx won't follow redirects (follow_redirects=False), but we
                # still log a warning if the Location header points elsewhere.
                if response.is_redirect:
                    location = response.headers.get("location", "")
                    if location and not self._is_same_domain(url, location):
                        self.console.log(
                            f"[yellow][DEBUG] {method} {url} -> {response.status_code} "
                            f"(cross-domain redirect to {location})[/yellow]"
                        )
                    else:
                        self.console.log(
                            f"[dim][DEBUG] {method} {url} -> {response.status_code} "
                            f"(redirect to {location})[/dim]"
                        )
                else:
                    self.console.log(
                        f"[dim][DEBUG] {method} {url} -> {response.status_code}[/dim]"
                    )

                return response

            except (httpx.NetworkError, httpx.TimeoutException) as exc:
                last_exc = exc
                attempt += 1
                self._last_request_time = time.monotonic()
                self.console.log(
                    f"[yellow][DEBUG] {method} {url} — transient error "
                    f"({exc.__class__.__name__}), attempt {attempt}/{self._max_retries}[/yellow]"
                )

            except Exception as exc:  # noqa: BLE001
                self.console.log(
                    f"[red][DEBUG] {method} {url} — unrecoverable error: {exc}[/red]"
                )
                self._last_request_time = time.monotonic()
                return None

        self.console.log(
            f"[red][DEBUG] {method} {url} — failed after {self._max_retries} retries: "
            f"{last_exc}[/red]"
        )
        return None

    def _enforce_rate_limit(self) -> None:
        """Sleep until the minimum inter-request delay has elapsed."""
        if self._last_request_time == 0.0:
            return
        elapsed_ms = (time.monotonic() - self._last_request_time) * 1000
        remaining_ms = self._delay_ms - elapsed_ms
        if remaining_ms > 0:
            time.sleep(remaining_ms / 1000)

    def _is_same_domain(self, url: str, redirect_url: str) -> bool:
        """Return ``True`` if *redirect_url* resolves to the same host as *url*.

        Relative redirect URLs (no scheme/host) are always considered same-domain.
        """
        redirect_parsed = urlparse(redirect_url)
        # A relative URL has no netloc — treat as same-domain.
        if not redirect_parsed.netloc:
            return True
        origin_parsed = urlparse(url)
        return origin_parsed.netloc.lower() == redirect_parsed.netloc.lower()

    # ── Auth helpers ─────────────────────────────────────────────────────────

    def make_auth_header(self, account: TestAccount) -> dict[str, str]:
        """Build auth headers for *account* using the configured strategy.

        Supports bearer (default), apikey, custom header, and cookie strategies.
        Cookie strategy returns empty headers — use :meth:`make_auth_cookies` instead.
        """
        if not account.token:
            return {}
        cfg = self.auth_config
        if cfg:
            if cfg.strategy == "bearer":
                return {"Authorization": f"Bearer {account.token}"}
            elif cfg.strategy == "apikey":
                return {"X-API-Key": account.token}
            elif cfg.strategy == "header":
                return {cfg.header_name: account.token}
            elif cfg.strategy == "cookie":
                return {}
        return {"Authorization": f"Bearer {account.token}"}

    def make_auth_cookies(self, account: TestAccount) -> dict[str, str]:
        """Return a cookie dict for *account* (only for cookie strategy)."""
        cfg = self.auth_config
        if cfg and cfg.strategy == "cookie" and account.token:
            name = cfg.cookie_name or "session"
            return {name: account.token}
        return {}

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self.http.close()
