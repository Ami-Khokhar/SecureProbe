"""RateLimitTester — tests API endpoints for missing or insufficient rate limiting.

Tests for:
- Complete absence of rate limiting (no 429 observed over a full burst)
- Late rate limiting (429 arrives later than the configured threshold)

The tester focuses on authentication-adjacent endpoints by default (login,
signup, password-reset, token refresh, etc.) and fires a configurable burst of
rapid POST requests, recording where in the sequence a 429 first appears.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import httpx

from ..models import Endpoint, Finding, RateLimitConfig, ReproductionStep
from .base_tester import BaseTester

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

# ── Module-level constants ────────────────────────────────────────────────────

AUTH_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "signup",
    "register",
    "reset",
    "forgot",
    "verify",
    "token",
    "refresh",
)

PLACEHOLDER_BODIES: dict[str, dict] = {
    "login": {"email": "test@example.com", "password": "placeholder"},
    "signin": {"email": "test@example.com", "password": "placeholder"},
    "signup": {"email": "test@example.com", "password": "placeholder", "name": "Test"},
    "register": {
        "email": "test@example.com",
        "password": "placeholder",
        "name": "Test",
    },
    "reset": {"email": "test@example.com"},
    "forgot": {"email": "test@example.com"},
    "verify": {"code": "000000"},
    "token": {
        "grant_type": "password",
        "username": "test@example.com",
        "password": "placeholder",
    },
    "refresh": {"refresh_token": "placeholder_token"},
    "default": {"data": "placeholder"},
}


class RateLimitTester(BaseTester):
    """Tests configured (or auto-detected) endpoints for rate-limiting deficiencies.

    By default the tester selects all endpoints whose path contains an
    authentication-related keyword and that either require a token *or* accept
    a non-GET method.  Explicit endpoint paths can be supplied via
    :class:`~securepro.models.RateLimitConfig` to override auto-detection.

    Each selected endpoint receives a rapid burst of POST requests.  The
    tester records the sequence number of the first HTTP 429 response and
    compares it against the ``expect_429_after`` threshold:

    - 429 at or before threshold → pass (no finding)
    - 429 after threshold        → ``Finding`` with severity ``"medium"``
    - No 429 at all              → ``Finding`` with severity ``"high"``
    """

    # ── Constructor ───────────────────────────────────────────────────────────

    def __init__(
        self,
        base_url: str,
        rate_limit_config: RateLimitConfig | None = None,
        **kwargs,
    ) -> None:
        """Initialise the tester.

        Args:
            base_url: Root URL of the application under test (no trailing slash).
            rate_limit_config: Optional rate-limit configuration.  When ``None``
                a default :class:`~securepro.models.RateLimitConfig` is used.
            **kwargs: Forwarded verbatim to :class:`~securepro.testers.BaseTester`.
                Must include at least ``client`` (:class:`httpx.Client`).
        """
        super().__init__(base_url=base_url, **kwargs)
        self.rate_limit_config: RateLimitConfig = rate_limit_config or RateLimitConfig()

    # ── Filtering helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _should_test(endpoint: Endpoint) -> bool:
        """Decide whether *endpoint* is a candidate for rate-limit testing.

        An endpoint is selected when **both** of the following are true:

        1. Its path (lowercased) contains at least one :data:`AUTH_KEYWORDS`
           token.
        2. It is either a non-GET endpoint *or* it requires authentication.
           This excludes unauthenticated read-only endpoints that are unlikely
           to be brute-force targets.

        Args:
            endpoint: The endpoint to evaluate.

        Returns:
            ``True`` if the endpoint should be tested, ``False`` otherwise.
        """
        path_lower = endpoint.path.lower()
        has_auth_keyword = any(kw in path_lower for kw in AUTH_KEYWORDS)
        if not has_auth_keyword:
            return False

        is_mutating_or_protected = (
            endpoint.method.upper() != "GET" or endpoint.auth_required
        )
        return is_mutating_or_protected

    def _resolve_targets(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        """Return the subset of *endpoints* that should be tested.

        If explicit paths are listed in :attr:`rate_limit_config`, only
        endpoints whose path appears in that list are returned.  Otherwise
        :meth:`_should_test` is used as the filter.

        Args:
            endpoints: All discovered/configured endpoints for the target.

        Returns:
            The filtered list of endpoints to probe.
        """
        explicit = self.rate_limit_config.endpoints
        if explicit:
            explicit_set = set(explicit)
            return [ep for ep in endpoints if ep.path in explicit_set]
        keyword_targets = [ep for ep in endpoints if self._should_test(ep)]
        if keyword_targets:
            return keyword_targets
        # Fallback: auth_required non-GET endpoints are likely brute-force targets
        # even when their path contains no auth keyword (e.g. /api/session, /api/user).
        return [
            ep for ep in endpoints
            if ep.auth_required and ep.method.upper() != "GET"
        ]

    # ── Body construction ─────────────────────────────────────────────────────

    @staticmethod
    def _get_placeholder_body(path: str) -> dict:
        """Return a sensible placeholder JSON body for *path*.

        The path is searched (lowercased) for each key in :data:`AUTH_KEYWORDS`
        in order.  The first matching keyword determines the body template.  If
        no keyword matches, the ``"default"`` template is returned.

        Args:
            path: The endpoint path (e.g. ``"/api/auth/login"``).

        Returns:
            A dict suitable for use as a JSON request body.
        """
        path_lower = path.lower()
        for kw in AUTH_KEYWORDS:
            if kw in path_lower:
                return dict(PLACEHOLDER_BODIES[kw])
        return dict(PLACEHOLDER_BODIES["default"])

    # ── Per-endpoint probe ────────────────────────────────────────────────────

    def _test_endpoint(self, endpoint: Endpoint) -> Finding | None:
        """Probe a single *endpoint* with a rapid burst of POST requests.

        Fires :attr:`RateLimitConfig.requests_per_burst` sequential POST
        requests as fast as the base-class rate limiter allows (the caller
        should set ``SECUREPRO_REQUEST_DELAY_MS=0`` for authentic burst tests).

        The method records ``(request_number, status_code)`` for every response
        and looks for the first HTTP 429.

        Decision table:

        ==============================  =========  =================================
        Outcome                         Severity   Title
        ==============================  =========  =================================
        429 ≤ ``expect_429_after``      –          *(no finding, endpoint passes)*
        429 > ``expect_429_after``      medium     "Late Rate Limiting"
        No 429 in entire burst          high       "No Rate Limiting Detected"
        ==============================  =========  =================================

        Args:
            endpoint: The endpoint to probe.

        Returns:
            A :class:`~securepro.models.Finding` describing the deficiency, or
            ``None`` if rate limiting is adequate.
        """
        cfg = self.rate_limit_config
        url = f"{self.base_url}{endpoint.path}"
        body = self._get_placeholder_body(endpoint.path)

        results: list[tuple[int, int]] = []  # (request_number, status_code)
        first_429_at: int | None = None

        for req_num in range(1, cfg.requests_per_burst + 1):
            response: httpx.Response | None = self._request(
                "POST",
                url,
                json=body,
                headers={"Content-Type": "application/json"},
            )

            if response is None:
                # _request() already logged the failure; treat as a skipped
                # iteration rather than a hard stop.
                continue

            results.append((req_num, response.status_code))

            if response.status_code == 429 and first_429_at is None:
                first_429_at = req_num
                # No need to continue firing once we've found the first 429.
                break

        # ── Evaluate result ───────────────────────────────────────────────────

        affected = f"{endpoint.method.upper()} {endpoint.path}"

        if first_429_at is not None and first_429_at <= cfg.expect_429_after:
            # Rate limiting is present and kicks in early enough — pass.
            self.console.log(
                f"[green][RateLimitTester][/green] {affected} — rate limiting "
                f"detected at request #{first_429_at} (threshold: "
                f"{cfg.expect_429_after}). Pass."
            )
            return None

        if first_429_at is None:
            # If every response was 401 the endpoint rejects unauthenticated
            # requests before rate-limiting applies; we cannot assess rate
            # limiting without valid credentials — skip rather than false-positive.
            if results and all(s == 401 for _, s in results):
                self.console.log(
                    f"[dim][RateLimitTester][/dim] {affected} — all "
                    f"{len(results)} responses were 401 (auth required); "
                    "cannot assess rate limiting without credentials. Skipping."
                )
                return None

            # No 429 observed over the entire burst.
            results_summary = ", ".join(
                f"#{n}={s}" for n, s in results[:10]
            )
            if len(results) > 10:
                results_summary += f", … ({len(results)} total)"

            return Finding(
                title="No Rate Limiting Detected",
                severity="high",
                category="rate-limiting",
                affected_endpoint=affected,
                description=(
                    f"A burst of {cfg.requests_per_burst} rapid POST requests "
                    f"was sent to {url} and none received an HTTP 429 (Too Many "
                    "Requests) response.  Without rate limiting an attacker can "
                    "brute-force credentials or abuse the endpoint without "
                    "throttling.\n\n"
                    f"Sample response codes: {results_summary}"
                ),
                reproduction=ReproductionStep(
                    method="POST",
                    url=url,
                    headers={"Content-Type": "application/json"},
                    body=body,
                    expected_result=(
                        f"HTTP 429 by request #{cfg.expect_429_after} at the latest"
                    ),
                    actual_result=(
                        f"No HTTP 429 observed after {cfg.requests_per_burst} requests"
                    ),
                ),
                recommendation=(
                    "Implement server-side rate limiting on this endpoint "
                    f"(e.g. max {cfg.expect_429_after} attempts per short window per "
                    "IP/account).  Consider exponential back-off, account lockout "
                    "after repeated failures, and CAPTCHA for sensitive flows such "
                    "as login and password reset."
                ),
            )

        # first_429_at > cfg.expect_429_after — late rate limiting.
        return Finding(
            title="Late Rate Limiting",
            severity="medium",
            category="rate-limiting",
            affected_endpoint=affected,
            description=(
                f"A burst of {cfg.requests_per_burst} rapid POST requests was sent "
                f"to {url}.  The first HTTP 429 (Too Many Requests) response was "
                f"observed at request #{first_429_at}, which exceeds the expected "
                f"threshold of {cfg.expect_429_after} requests.  An attacker has "
                f"{first_429_at - 1} unanswered attempts before throttling begins."
            ),
            reproduction=ReproductionStep(
                method="POST",
                url=url,
                headers={"Content-Type": "application/json"},
                body=body,
                expected_result=(
                    f"HTTP 429 by request #{cfg.expect_429_after} at the latest"
                ),
                actual_result=(
                    f"HTTP 429 first observed at request #{first_429_at}"
                ),
            ),
            recommendation=(
                f"Lower the rate-limiting threshold so that HTTP 429 is returned "
                f"by request #{cfg.expect_429_after} at the latest.  Review your "
                "WAF, API gateway, or application-level rate-limiter configuration "
                "to ensure the window and limit values are appropriate for the "
                "sensitivity of this endpoint."
            ),
        )

    # ── Public entry-point ────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Probe all resolved targets and return rate-limiting findings.

        Resolves the list of endpoints to test via :meth:`_resolve_targets`,
        then calls :meth:`_test_endpoint` for each.  Exceptions from individual
        probes are caught and logged so that one failing endpoint does not abort
        the entire run.

        Args:
            endpoints: All discovered/configured endpoints for the target.

        Returns:
            A (possibly empty) list of :class:`~securepro.models.Finding`
            instances for every rate-limiting deficiency detected.
        """
        targets = self._resolve_targets(endpoints)

        if not targets:
            self.console.log(
                "[bold yellow][RateLimitTester][/bold yellow] No eligible "
                "endpoints found — skipping rate-limit checks."
            )
            return []

        self.console.log(
            f"[bold cyan][RateLimitTester][/bold cyan] Testing "
            f"{len(targets)} endpoint(s) with a burst of "
            f"{self.rate_limit_config.requests_per_burst} requests each …"
        )

        findings: list[Finding] = []

        for endpoint in targets:
            affected = f"{endpoint.method.upper()} {endpoint.path}"
            try:
                finding = self._test_endpoint(endpoint)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "RateLimitTester: unexpected error while testing %s — %s: %s",
                    affected,
                    type(exc).__name__,
                    exc,
                )
                self.console.log(
                    f"[yellow][RateLimitTester][/yellow] Skipping {affected} "
                    f"due to unexpected error: {exc}"
                )
                continue

            if finding is not None:
                findings.append(finding)

        self.console.log(
            f"[bold cyan][RateLimitTester][/bold cyan] Done — "
            f"{len(findings)} finding(s) recorded."
        )
        return findings
