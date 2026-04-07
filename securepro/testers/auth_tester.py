"""AuthTester — tests for broken authentication and authorization flaws.

Tests for:
- Unauthenticated access to auth-required endpoints
- Expired JWT token acceptance
- JWT algorithm confusion (alg:none)
- Tampered JWT acceptance
- JWT signed with empty secret
- Missing expiry claim in JWT
- Missing rate limiting on login endpoints
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any

import httpx
from rich.console import Console

from ..models import Endpoint, Finding, ReproductionStep, TestAccount
from .base_tester import BaseTester


# ── Module-level rich console ─────────────────────────────────────────────────

_console = Console()


class AuthTester(BaseTester):
    """Tests all provided endpoints for authentication and authorization flaws.

    Requires ``self.accounts`` to be populated with at least one
    :class:`~securepro.models.TestAccount` (UserA).  When ``accounts`` is
    ``None`` all checks are skipped and an empty list is returned.
    """

    # ── Constructor ───────────────────────────────────────────────────────────

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts: list[TestAccount] | None = None,
        auth_config=None,
    ) -> None:
        """Initialise the tester.

        Args:
            base_url: Root URL of the application under test (no trailing slash).
            client: Pre-configured :class:`httpx.Client` to use for all requests.
            accounts: Optional list of test accounts.  Index 0 is treated as
                UserA and is the source of real JWTs for manipulation checks.
            auth_config: Optional :class:`~securepro.models.AuthConfig` for
                pre-existing token strategies.
        """
        super().__init__(base_url, client, accounts, auth_config=auth_config)
        self._client = client

    # ── Public entry-point ────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Probe each endpoint for authentication weaknesses and return findings.

        Args:
            endpoints: All discovered/configured endpoints for the target.

        Returns:
            A (possibly empty) list of :class:`~securepro.models.Finding`
            instances for every vulnerability detected.
        """
        if self.accounts is None:
            _console.print(
                "[bold yellow]AuthTester:[/] No test accounts available — "
                "skipping all authentication checks."
            )
            return []

        findings: list[Finding] = []

        # Filter to only auth-required endpoints for most checks.
        protected = [ep for ep in endpoints if ep.auth_required]

        if not protected:
            _console.print(
                "[bold yellow]AuthTester:[/] No auth-required endpoints found — "
                "skipping per-endpoint checks."
            )
        else:
            findings.extend(self._check_no_token_access(protected))
            findings.extend(self._check_expired_token(protected))
            findings.extend(self._check_none_alg(protected))
            findings.extend(self._check_tampered_jwt(protected))
            findings.extend(self._check_weak_secret(protected))

        findings.extend(self._check_missing_exp_claim())
        findings.extend(self._check_rate_limiting_on_login())

        return findings

    # ── Check 1: No-token access ──────────────────────────────────────────────

    def _check_no_token_access(self, protected: list[Endpoint]) -> list[Finding]:
        """Send requests with no Authorization header to every protected endpoint.

        A 200/201/202 response indicates the endpoint is not actually enforcing
        authentication.

        Args:
            protected: Auth-required endpoints to probe.

        Returns:
            One :class:`~securepro.models.Finding` per vulnerable endpoint.
        """
        _console.print("[bold cyan]AuthTester:[/] Check 1 — No-token access …")
        findings: list[Finding] = []

        for ep in protected:
            url = f"{self.base_url}{ep.path}"
            resp = self._request(ep.method, url, headers={})
            if resp is None:
                continue

            if resp.status_code in (200, 201, 202):
                findings.append(
                    Finding(
                        title="Unauthenticated Access to Protected Endpoint",
                        severity="critical",
                        category="Broken Authentication",
                        affected_endpoint=f"{ep.method} {ep.path}",
                        description=(
                            f"The endpoint {ep.method} {ep.path} returned HTTP "
                            f"{resp.status_code} when called without any "
                            "Authorization header.  Authentication is not enforced."
                        ),
                        reproduction=ReproductionStep(
                            method=ep.method,
                            url=url,
                            headers={},
                            body=None,
                            expected_result="401 Unauthorized or 403 Forbidden",
                            actual_result=f"HTTP {resp.status_code}",
                        ),
                        recommendation=(
                            "Ensure every protected endpoint validates the presence "
                            "and validity of an Authorization token before processing "
                            "the request."
                        ),
                    )
                )

        return findings

    # ── Check 2: Expired token ────────────────────────────────────────────────

    def _check_expired_token(self, protected: list[Endpoint]) -> list[Finding]:
        """Send an expired JWT (exp set to yesterday) to every protected endpoint.

        A 200 response means the server accepts tokens past their expiry time.

        Args:
            protected: Auth-required endpoints to probe.

        Returns:
            One :class:`~securepro.models.Finding` per vulnerable endpoint.
        """
        _console.print("[bold cyan]AuthTester:[/] Check 2 — Expired token …")
        findings: list[Finding] = []

        token_source = self._get_user_a_token()
        if token_source is None:
            _console.print(
                "[yellow]AuthTester:[/] No UserA token available — "
                "skipping expired-token check."
            )
            return findings

        expired_token = self._craft_expired_token(token_source)
        if expired_token is None:
            _console.print(
                "[yellow]AuthTester:[/] Could not craft expired token — "
                "skipping expired-token check."
            )
            return findings

        headers = {"Authorization": f"Bearer {expired_token}"}

        for ep in protected:
            url = f"{self.base_url}{ep.path}"
            resp = self._request(ep.method, url, headers=headers)
            if resp is None:
                continue

            if resp.status_code == 200:
                findings.append(
                    Finding(
                        title="Expired Token Accepted",
                        severity="critical",
                        category="Broken Authentication",
                        affected_endpoint=f"{ep.method} {ep.path}",
                        description=(
                            f"The endpoint {ep.method} {ep.path} returned HTTP 200 "
                            "when presented with a JWT whose `exp` claim is set to "
                            "yesterday.  The server is not validating token expiry."
                        ),
                        reproduction=ReproductionStep(
                            method=ep.method,
                            url=url,
                            headers={"Authorization": "Bearer <expired_jwt>"},
                            body=None,
                            expected_result="401 Unauthorized",
                            actual_result="HTTP 200",
                        ),
                        recommendation=(
                            "Validate the `exp` claim on every incoming JWT and "
                            "reject tokens whose expiry timestamp is in the past."
                        ),
                    )
                )

        return findings

    # ── Check 3: JWT with alg=none ────────────────────────────────────────────

    def _check_none_alg(self, protected: list[Endpoint]) -> list[Finding]:
        """Send a JWT re-encoded with ``alg: none`` and an empty signature.

        If the server accepts this token, it is vulnerable to the ``alg:none``
        attack and does not enforce signature validation.

        Args:
            protected: Auth-required endpoints to probe.

        Returns:
            One :class:`~securepro.models.Finding` per vulnerable endpoint.
        """
        _console.print("[bold cyan]AuthTester:[/] Check 3 — JWT alg:none …")
        findings: list[Finding] = []

        token_source = self._get_user_a_token()
        if token_source is None:
            _console.print(
                "[yellow]AuthTester:[/] No UserA token available — "
                "skipping alg:none check."
            )
            return findings

        none_token = self._craft_none_alg_token(token_source)
        if none_token is None:
            _console.print(
                "[yellow]AuthTester:[/] Could not craft alg:none token — "
                "skipping alg:none check."
            )
            return findings

        headers = {"Authorization": f"Bearer {none_token}"}

        for ep in protected:
            url = f"{self.base_url}{ep.path}"
            resp = self._request(ep.method, url, headers=headers)
            if resp is None:
                continue

            if resp.status_code == 200:
                findings.append(
                    Finding(
                        title="JWT with alg:none Accepted",
                        severity="critical",
                        category="Broken Authentication",
                        affected_endpoint=f"{ep.method} {ep.path}",
                        description=(
                            f"The endpoint {ep.method} {ep.path} returned HTTP 200 "
                            "when presented with a JWT whose header specifies "
                            '`"alg": "none"` and carries an empty signature.  '
                            "The server is not enforcing signature validation."
                        ),
                        reproduction=ReproductionStep(
                            method=ep.method,
                            url=url,
                            headers={"Authorization": "Bearer <alg-none-jwt>"},
                            body=None,
                            expected_result="401 Unauthorized or 403 Forbidden",
                            actual_result="HTTP 200",
                        ),
                        recommendation=(
                            "Explicitly whitelist the allowed signing algorithms "
                            "(e.g. HS256, RS256) and reject any token whose header "
                            'declares `"alg": "none"` or an unexpected algorithm.'
                        ),
                    )
                )

        return findings

    # ── Check 4: Tampered JWT ─────────────────────────────────────────────────

    def _check_tampered_jwt(self, protected: list[Endpoint]) -> list[Finding]:
        """Send a JWT with a modified payload but an invalid signature.

        If the server accepts the tampered token, it is not verifying the
        cryptographic signature against the payload.

        Args:
            protected: Auth-required endpoints to probe.

        Returns:
            One :class:`~securepro.models.Finding` per vulnerable endpoint.
        """
        _console.print("[bold cyan]AuthTester:[/] Check 4 — Tampered JWT …")
        findings: list[Finding] = []

        token_source = self._get_user_a_token()
        if token_source is None:
            _console.print(
                "[yellow]AuthTester:[/] No UserA token available — "
                "skipping tampered-JWT check."
            )
            return findings

        tampered_token = self._craft_tampered_token(token_source)
        if tampered_token is None:
            _console.print(
                "[yellow]AuthTester:[/] Could not craft tampered token — "
                "skipping tampered-JWT check."
            )
            return findings

        headers = {"Authorization": f"Bearer {tampered_token}"}

        for ep in protected:
            url = f"{self.base_url}{ep.path}"
            resp = self._request(ep.method, url, headers=headers)
            if resp is None:
                continue

            if resp.status_code == 200:
                findings.append(
                    Finding(
                        title="Tampered JWT Accepted",
                        severity="high",
                        category="Broken Authentication",
                        affected_endpoint=f"{ep.method} {ep.path}",
                        description=(
                            f"The endpoint {ep.method} {ep.path} returned HTTP 200 "
                            "when presented with a JWT whose payload has been "
                            "modified and whose signature is therefore invalid.  "
                            "The server is not verifying the JWT signature."
                        ),
                        reproduction=ReproductionStep(
                            method=ep.method,
                            url=url,
                            headers={"Authorization": "Bearer <tampered-jwt>"},
                            body=None,
                            expected_result="401 Unauthorized",
                            actual_result="HTTP 200",
                        ),
                        recommendation=(
                            "Always verify the JWT signature using the correct "
                            "secret or public key before trusting any claims in the "
                            "payload.  Use a well-maintained JWT library and never "
                            "skip signature verification."
                        ),
                    )
                )

        return findings

    # ── Check 5: Weak signing — empty secret ─────────────────────────────────

    def _check_weak_secret(self, protected: list[Endpoint]) -> list[Finding]:
        """Craft a JWT signed with an empty HMAC-SHA256 secret and probe endpoints.

        Uses :mod:`python-jose` to sign the token with ``""`` as the secret.  If
        the server accepts it the signing key is empty or trivially guessable.

        Args:
            protected: Auth-required endpoints to probe.

        Returns:
            One :class:`~securepro.models.Finding` per vulnerable endpoint.
        """
        _console.print(
            "[bold cyan]AuthTester:[/] Check 5 — JWT signed with empty secret …"
        )
        findings: list[Finding] = []

        token_source = self._get_user_a_token()
        payload: dict[str, Any]

        if token_source is not None:
            decoded = self._decode_jwt_payload(token_source)
            if decoded is not None:
                payload = decoded
                # Refresh timing claims to avoid exp rejection interfering.
                now = int(time.time())
                payload["iat"] = now
                payload["exp"] = now + 3600
            else:
                payload = self._minimal_payload()
        else:
            payload = self._minimal_payload()

        empty_secret_token = self._sign_with_empty_secret(payload)
        if empty_secret_token is None:
            _console.print(
                "[yellow]AuthTester:[/] Could not sign token with empty secret "
                "(python-jose unavailable?) — skipping weak-secret check."
            )
            return findings

        headers = {"Authorization": f"Bearer {empty_secret_token}"}

        for ep in protected:
            url = f"{self.base_url}{ep.path}"
            resp = self._request(ep.method, url, headers=headers)
            if resp is None:
                continue

            if resp.status_code == 200:
                findings.append(
                    Finding(
                        title="JWT Signed with Empty Secret Accepted",
                        severity="critical",
                        category="Broken Authentication",
                        affected_endpoint=f"{ep.method} {ep.path}",
                        description=(
                            f"The endpoint {ep.method} {ep.path} returned HTTP 200 "
                            "when presented with a JWT signed using an empty string "
                            "as the HMAC-SHA256 secret.  The application is using a "
                            "trivially guessable signing key."
                        ),
                        reproduction=ReproductionStep(
                            method=ep.method,
                            url=url,
                            headers={"Authorization": "Bearer <empty-secret-jwt>"},
                            body=None,
                            expected_result="401 Unauthorized or 403 Forbidden",
                            actual_result="HTTP 200",
                        ),
                        recommendation=(
                            "Use a cryptographically random secret of at least 256 "
                            "bits for HMAC-SHA256 JWT signing.  Store it in a "
                            "secrets manager and rotate it regularly."
                        ),
                    )
                )

        return findings

    # ── Check 6: Missing exp claim ────────────────────────────────────────────

    def _check_missing_exp_claim(self) -> list[Finding]:
        """Inspect UserA's actual token for the presence of an ``exp`` claim.

        No HTTP request is made; the check is purely a structural inspection of
        the JWT payload.

        Returns:
            A single :class:`~securepro.models.Finding` if ``exp`` is absent.
        """
        _console.print("[bold cyan]AuthTester:[/] Check 6 — Missing exp claim …")

        token_source = self._get_user_a_token()
        if token_source is None:
            _console.print(
                "[yellow]AuthTester:[/] No UserA token available — "
                "skipping missing-exp check."
            )
            return []

        payload = self._decode_jwt_payload(token_source)
        if payload is None:
            _console.print(
                "[yellow]AuthTester:[/] Could not decode UserA JWT payload — "
                "skipping missing-exp check."
            )
            return []

        if "exp" not in payload:
            return [
                Finding(
                    title="JWT Missing Expiry Claim",
                    severity="medium",
                    category="Broken Authentication",
                    affected_endpoint="JWT payload (UserA token)",
                    description=(
                        "UserA's JWT does not contain an `exp` (expiry) claim.  "
                        "Tokens without an expiry never become invalid, meaning "
                        "a stolen token grants permanent access."
                    ),
                    reproduction=ReproductionStep(
                        method="N/A",
                        url="N/A",
                        headers={},
                        body=None,
                        expected_result="JWT payload contains an `exp` claim",
                        actual_result="JWT payload has no `exp` key",
                    ),
                    recommendation=(
                        "Always include an `exp` claim in issued JWTs and set a "
                        "reasonable lifetime (e.g. 15–60 minutes for access tokens)."
                    ),
                )
            ]

        return []

    # ── Check 7: Rate limiting on login ───────────────────────────────────────

    def _check_rate_limiting_on_login(self) -> list[Finding]:
        """Send 20 rapid POST requests to common login paths and look for 429.

        Probes ``{base_url}/api/auth/login`` and ``{base_url}/api/auth/signin``
        in turn, stopping at the first path that responds to any request.

        Returns:
            A single :class:`~securepro.models.Finding` if no 429 is observed.
        """
        _console.print(
            "[bold cyan]AuthTester:[/] Check 7 — Rate limiting on login endpoint …"
        )

        login_paths = ["/api/auth/login", "/api/auth/signin"]
        login_url: str | None = None

        # Determine which login path is reachable.
        for path in login_paths:
            candidate = f"{self.base_url}{path}"
            try:
                probe = self._client.post(
                    candidate,
                    json={"username": "probe", "password": "probe"},
                    timeout=5,
                )
                # Any real HTTP response (even 400/401/422) means the path exists.
                login_url = candidate
                break
            except Exception:
                continue

        if login_url is None:
            _console.print(
                "[yellow]AuthTester:[/] No reachable login endpoint found — "
                "skipping rate-limit check."
            )
            return []

        _console.print(
            f"[cyan]AuthTester:[/] Sending 20 rapid login requests to {login_url} …"
        )

        got_429 = False
        dummy_body = {"username": "ratelimitcheck", "password": "ratelimitcheck"}

        for _ in range(20):
            try:
                resp = self._client.post(login_url, json=dummy_body, timeout=5)
                if resp.status_code == 429:
                    got_429 = True
                    break
            except Exception:
                # Network hiccup — count the attempt and continue.
                continue

        if got_429:
            _console.print(
                "[green]AuthTester:[/] Rate limiting detected on login endpoint."
            )
            return []

        return [
            Finding(
                title="No Rate Limiting on Login Endpoint",
                severity="medium",
                category="Security Misconfiguration",
                affected_endpoint=f"POST {login_url.replace(self.base_url, '')}",
                description=(
                    f"Twenty rapid POST requests were sent to {login_url} and none "
                    "received a 429 (Too Many Requests) response.  Without rate "
                    "limiting an attacker can brute-force credentials without "
                    "throttling."
                ),
                reproduction=ReproductionStep(
                    method="POST",
                    url=login_url,
                    headers={"Content-Type": "application/json"},
                    body=dummy_body,
                    expected_result="HTTP 429 after several rapid requests",
                    actual_result="HTTP responses never included 429 over 20 requests",
                ),
                recommendation=(
                    "Implement rate limiting (e.g. max 5 failed attempts per minute "
                    "per IP) on the login endpoint.  Consider adding account lockout "
                    "and CAPTCHA for repeated failures."
                ),
            )
        ]

    # ── JWT helper methods ────────────────────────────────────────────────────

    def _base64url_encode(self, data: bytes) -> str:
        """Encode *data* to a base64url string without padding.

        Args:
            data: Raw bytes to encode.

        Returns:
            A base64url-encoded string with ``=`` padding stripped.
        """
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def _base64url_decode(self, data: str) -> bytes:
        """Decode a (possibly unpadded) base64url string to bytes.

        Args:
            data: Base64url-encoded string, with or without ``=`` padding.

        Returns:
            Decoded bytes.
        """
        # Re-add padding so Python's decoder is happy.
        padding = 4 - len(data) % 4
        if padding != 4:
            data += "=" * padding
        return base64.urlsafe_b64decode(data)

    def _decode_jwt_payload(self, token: str) -> dict[str, Any] | None:
        """Extract and JSON-decode the payload section of a JWT.

        No signature verification is performed — this is purely a structural
        decode used to read claims.

        Args:
            token: A JWT string in ``header.payload.signature`` format.

        Returns:
            The decoded payload as a dict, or ``None`` if decoding fails.
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            payload_bytes = self._base64url_decode(parts[1])
            return json.loads(payload_bytes)
        except Exception:
            return None

    def _craft_none_alg_token(self, token: str) -> str | None:
        """Build a JWT with ``alg: none`` and an empty signature.

        The original payload is preserved unchanged; only the header is
        replaced to declare ``alg: none``.

        Format: ``base64url(header).base64url(payload).`` (trailing dot).

        Args:
            token: A valid JWT whose payload will be reused.

        Returns:
            The crafted token string, or ``None`` if *token* cannot be parsed.
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            none_header = {"alg": "none", "typ": "JWT"}
            encoded_header = self._base64url_encode(
                json.dumps(none_header, separators=(",", ":")).encode()
            )
            # Reuse the original payload segment as-is.
            return f"{encoded_header}.{parts[1]}."
        except Exception:
            return None

    def _craft_expired_token(self, token: str) -> str | None:
        """Build a JWT identical to *token* but with ``exp`` set to yesterday.

        The header is preserved; the payload ``exp`` claim is overwritten to
        a timestamp 86 400 seconds in the past.  The signature segment is
        replaced with zeroed bytes so the token is structurally valid but
        cryptographically invalid (verifying servers should reject on sig or exp).

        Args:
            token: A valid JWT to use as a template.

        Returns:
            The crafted token string, or ``None`` if *token* cannot be parsed.
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            payload = self._decode_jwt_payload(token)
            if payload is None:
                return None

            yesterday = int(time.time()) - 86_400
            payload["exp"] = yesterday
            payload["iat"] = yesterday - 3600

            encoded_payload = self._base64url_encode(
                json.dumps(payload, separators=(",", ":")).encode()
            )

            # Keep the original header; use a zeroed-out fake signature.
            fake_sig = self._base64url_encode(b"\x00" * 32)
            return f"{parts[0]}.{encoded_payload}.{fake_sig}"
        except Exception:
            return None

    def _craft_tampered_token(self, token: str) -> str | None:
        """Build a JWT with a modified payload claim and an invalid signature.

        Attempts to change ``user_id`` then ``sub`` to a random UUID value.  If
        neither field exists a new ``user_id`` key is injected.  The signature
        segment is replaced with a zero-filled stub.

        Args:
            token: A valid JWT to use as a template.

        Returns:
            The crafted token string, or ``None`` if *token* cannot be parsed.
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            payload = self._decode_jwt_payload(token)
            if payload is None:
                return None

            random_id = str(uuid.uuid4())
            if "user_id" in payload:
                payload["user_id"] = random_id
            elif "sub" in payload:
                payload["sub"] = random_id
            else:
                payload["user_id"] = random_id

            encoded_payload = self._base64url_encode(
                json.dumps(payload, separators=(",", ":")).encode()
            )

            fake_sig = self._base64url_encode(b"\x00" * 32)
            return f"{parts[0]}.{encoded_payload}.{fake_sig}"
        except Exception:
            return None

    # ── Signing helper (uses python-jose) ─────────────────────────────────────

    def _sign_with_empty_secret(self, payload: dict[str, Any]) -> str | None:
        """Sign *payload* as a JWT using HMAC-SHA256 with an empty string secret.

        Uses :mod:`python-jose` so the resulting token is structurally identical
        to one issued by a real server.

        Args:
            payload: JWT claims dict to embed in the token.

        Returns:
            The signed JWT string, or ``None`` if :mod:`jose` is not available
            or signing fails.
        """
        try:
            from jose import jwt as jose_jwt  # type: ignore[import]

            return jose_jwt.encode(payload, "", algorithm="HS256")
        except Exception:
            # Fall back to a manual HMAC-SHA256 construction so the check can
            # still run even without python-jose installed at test time.
            try:
                return self._sign_hs256_manual(payload, secret=b"")
            except Exception:
                return None

    def _sign_hs256_manual(
        self, payload: dict[str, Any], secret: bytes
    ) -> str:
        """Manually craft an HS256-signed JWT using stdlib :mod:`hmac`.

        Args:
            payload: JWT claims to embed.
            secret: Raw bytes to use as the HMAC key (empty for the weak-secret
                test).

        Returns:
            A properly formatted JWT string.
        """
        header = {"alg": "HS256", "typ": "JWT"}
        encoded_header = self._base64url_encode(
            json.dumps(header, separators=(",", ":")).encode()
        )
        encoded_payload = self._base64url_encode(
            json.dumps(payload, separators=(",", ":")).encode()
        )
        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
        encoded_sig = self._base64url_encode(sig)
        return f"{encoded_header}.{encoded_payload}.{encoded_sig}"

    # ── Internal utilities ────────────────────────────────────────────────────

    def _get_user_a_token(self) -> str | None:
        """Return the token belonging to UserA (index 0 in ``self.accounts``).

        Returns:
            The token string, or ``None`` if unavailable.
        """
        if not self.accounts:
            return None
        return self.accounts[0].token

    def _minimal_payload(self) -> dict[str, Any]:
        """Return a minimal JWT payload suitable for testing.

        Returns:
            A dict with ``sub``, ``iat``, and ``exp`` claims.
        """
        now = int(time.time())
        return {
            "sub": "securepro_test_user",
            "iat": now,
            "exp": now + 3600,
        }

    def _request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        timeout: int = 10,
    ) -> httpx.Response | None:
        """Dispatch an HTTP request using the configured client.

        Always sends with ``follow_redirects=False`` to prevent cross-domain
        redirect following.  Returns ``None`` on any network-level failure so
        that callers can use a simple ``if response is None: continue`` guard.

        Args:
            method: HTTP verb (case-insensitive).
            url: Full absolute URL to request.
            headers: Headers to include (merged with client defaults).
            timeout: Request timeout in seconds.

        Returns:
            The :class:`httpx.Response`, or ``None`` on network failure.
        """
        method_upper = method.upper()
        try:
            if method_upper == "GET":
                return self._client.get(url, headers=headers, timeout=timeout, follow_redirects=False)
            elif method_upper == "POST":
                return self._client.post(url, headers=headers, timeout=timeout, follow_redirects=False)
            elif method_upper == "PUT":
                return self._client.put(url, headers=headers, timeout=timeout, follow_redirects=False)
            elif method_upper == "PATCH":
                return self._client.patch(url, headers=headers, timeout=timeout, follow_redirects=False)
            elif method_upper == "DELETE":
                return self._client.delete(url, headers=headers, timeout=timeout, follow_redirects=False)
            else:
                # Default to GET for unknown verbs.
                return self._client.get(url, headers=headers, timeout=timeout, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            _console.print(
                f"[yellow]AuthTester:[/] Network error on {method_upper} {url}: {exc}"
            )
            return None
