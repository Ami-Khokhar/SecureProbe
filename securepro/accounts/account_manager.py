"""AccountManager — creates and cleans up temporary test accounts.

During a run, SecureProbe needs valid (and potentially multi-role) accounts
to exercise authenticated endpoints and test privilege-escalation scenarios.
AccountManager handles signup via the configured endpoint, persists tokens,
and deletes every account it created when the run finishes.
"""

from __future__ import annotations

import atexit
import logging
import random
import string
import uuid
from typing import Any, Optional

import httpx
from rich.console import Console

from ..models import AuthConfig, TestAccount, RunConfig
from ..result_collector import ResourceRegistry


# ── Custom exceptions ─────────────────────────────────────────────────────────

class AccountCreationError(Exception):
    """Raised when account creation fails for either UserA or UserB."""
    pass


# ── AccountManager ────────────────────────────────────────────────────────────

class AccountManager:
    """Manages the lifecycle of temporary test accounts for a run.

    Two accounts are created at the start of each run (UserA and UserB) to
    enable privilege-escalation and horizontal access-control testing.
    Accounts are tracked internally and removed via :meth:`cleanup` at run end,
    regardless of success or failure.  An ``atexit`` handler ensures cleanup
    even on unexpected crashes.

    Args:
        config: The active :class:`~securepro.models.RunConfig`.
        http_client: A pre-configured :class:`httpx.Client` to reuse for all
            requests.  The caller owns its lifecycle.
    """

    _TOKEN_FIELDS = ("token", "access_token", "accessToken", "jwt")
    _USER_ID_FIELDS = ("id", "user_id", "userId")

    def __init__(self, config: RunConfig, http_client: httpx.Client) -> None:
        self._config = config
        self._client = http_client
        self._console = Console()
        self._account_a: Optional[TestAccount] = None
        self._account_b: Optional[TestAccount] = None
        self._cleaned_up: bool = False
        self._uses_preexisting_tokens: bool = False

        # Register an atexit handler so credentials are wiped even on crash.
        atexit.register(self._atexit_cleanup)

    # ── Public interface ──────────────────────────────────────────────────────

    def create_accounts(self) -> tuple[TestAccount, TestAccount]:
        """Create or load two test accounts (UserA and UserB).

        When ``auth`` is configured in the run config, pre-existing tokens are
        used directly and no signup request is made.  Otherwise, accounts are
        created via the signup endpoint as before.

        Returns:
            A ``(user_a, user_b)`` tuple of :class:`~securepro.models.TestAccount`.

        Raises:
            AccountCreationError: If either account could not be created (signup
                mode only).
        """
        auth_cfg: AuthConfig | None = self._config.auth

        if auth_cfg and auth_cfg.token_a:
            # ── Pre-existing token path ─────────────────────────────────────
            self._uses_preexisting_tokens = True
            self._console.print(
                "[bold cyan]AccountManager:[/] Using pre-existing auth tokens "
                f"(strategy={auth_cfg.strategy!r})"
            )
            self._account_a = TestAccount(
                username="preexisting_user_a",
                password="",
                token=auth_cfg.token_a,
                user_id=auth_cfg.user_id_a,
            )
            if auth_cfg.token_b:
                self._account_b = TestAccount(
                    username="preexisting_user_b",
                    password="",
                    token=auth_cfg.token_b,
                    user_id=auth_cfg.user_id_b,
                )
                self._console.print(
                    "[bold green]AccountManager:[/] Loaded UserA + UserB from config."
                )
            else:
                # Single-user mode: clone UserA so callers always get a pair.
                self._account_b = TestAccount(
                    username="preexisting_user_a_clone",
                    password="",
                    token=auth_cfg.token_a,
                    user_id=auth_cfg.user_id_a,
                )
                self._console.print(
                    "[bold green]AccountManager:[/] Loaded UserA from config "
                    "(UserB not provided — IDOR tests will be limited)."
                )
            return self._account_a, self._account_b

        # ── Signup path (original behaviour) ────────────────────────────────
        self._uses_preexisting_tokens = False
        self._console.print("[bold cyan]AccountManager:[/] Creating UserA …")
        self._account_a = self._register_account(label="UserA")

        self._console.print("[bold cyan]AccountManager:[/] Creating UserB …")
        self._account_b = self._register_account(label="UserB")

        self._console.print(
            f"[bold green]AccountManager:[/] Both accounts created "
            f"(userA={self._account_a.username!r}, userB={self._account_b.username!r})"
        )
        return self._account_a, self._account_b

    def cleanup(
        self,
        registry: ResourceRegistry | None = None,
    ) -> tuple[bool, list]:
        """Delete both test accounts from the remote application.

        Attempts multiple delete strategies in order:
        1. ``DELETE {base_url}/api/auth/account`` with bearer auth.
        2. ``DELETE {base_url}/api/users/{user_id}`` with bearer auth (if user_id known).
        3. ``POST {base_url}/api/auth/delete-account`` with bearer auth.

        If every strategy fails for an account a warning is logged but no
        exception is raised.  Credentials are zeroed from memory regardless of
        whether deletion succeeded.

        If *registry* is provided, any undeleted resources tracked in it are
        deleted via their ``delete_endpoint`` (using UserA's token where
        available).  Any resources that still cannot be deleted are returned
        so the caller can flag them in the report.

        Args:
            registry: Optional :class:`~securepro.result_collector.ResourceRegistry`
                produced by the IDOR tester.  When supplied, leftover resources
                are cleaned up and a list of any that remain is returned.

        Returns:
            A ``(accounts_cleaned_up, undeleted_resources)`` tuple where the
            first element is ``True`` if both accounts were successfully deleted
            and the second is the list of
            :class:`~securepro.models.TrackedResource` objects that could not
            be removed (empty when *registry* is ``None``).
        """
        if self._cleaned_up:
            return True, (registry.undeleted() if registry else [])

        self._cleaned_up = True
        results: list[bool] = []

        # Snapshot UserA's token before zeroing credentials so the resource
        # cleanup block below can still use it.
        user_a_token: str | None = (
            self._account_a.token if self._account_a else None
        )

        if self._uses_preexisting_tokens:
            # Pre-existing tokens: we don't own these accounts, skip deletion.
            self._console.print(
                "[bold cyan]AccountManager:[/] Pre-existing tokens — skipping account deletion."
            )
            self._account_a = None
            self._account_b = None
            success = True
        else:
            try:
                for account in (self._account_a, self._account_b):
                    if account is not None:
                        results.append(self._cleanup_single(account))
            except Exception as exc:  # noqa: BLE001
                self._console.print(
                    f"[bold yellow]AccountManager warning:[/] Unexpected error during cleanup: {exc}"
                )
                results.append(False)
            finally:
                # Zero all credential references regardless of outcome.
                self._account_a = None
                self._account_b = None

            success = all(results) if results else True
            if success:
                self._console.print("[bold green]AccountManager:[/] All accounts cleaned up.")
            else:
                self._console.print(
                    "[bold yellow]AccountManager:[/] Some accounts could not be deleted "
                    "(see warnings above).  Manual cleanup may be required."
                )

        if registry:
            for resource in registry.undeleted():
                if resource.delete_endpoint:
                    try:
                        headers: dict[str, str] = {}
                        if user_a_token:
                            headers["Authorization"] = f"Bearer {user_a_token}"
                        self._client.delete(
                            self._config.base_url
                            + resource.delete_endpoint.replace("{id}", resource.resource_id),
                            headers=headers,
                            timeout=10,
                        )
                        registry.mark_deleted(resource.resource_id)
                    except Exception:  # noqa: BLE001
                        pass  # flag undeleted below

        return success, (registry.undeleted() if registry else [])

    def _cleanup_single(self, account: TestAccount) -> bool:
        """Attempt to delete a single account using several fallback strategies.

        Args:
            account: The :class:`~securepro.models.TestAccount` to remove.

        Returns:
            ``True`` if the account was deleted, ``False`` if all strategies
            failed.
        """
        base = self._config.base_url
        auth = self._make_auth_header(account)

        strategies: list[tuple[str, str, dict]] = []

        # User-supplied delete endpoint wins — tried first
        if self._config.delete_endpoint:
            strategies.append(("DELETE", f"{base}{self._config.delete_endpoint}", auth))
            strategies.append(("POST",   f"{base}{self._config.delete_endpoint}", auth))

        # Built-in fallbacks
        strategies.append(("DELETE", f"{base}/api/auth/account", auth))
        if account.user_id:
            strategies.append(("DELETE", f"{base}/api/users/{account.user_id}", auth))
        strategies.append(("POST", f"{base}/api/auth/delete-account", auth))

        for method, url, headers in strategies:
            try:
                if method == "DELETE":
                    response = self._client.delete(url, headers=headers)
                else:
                    response = self._client.post(url, headers=headers)

                if response.status_code in (200, 204):
                    self._console.print(
                        f"[cyan]AccountManager:[/] Deleted account "
                        f"{account.username!r} via {method} {url}"
                    )
                    return True

                # 404 means the cleanup route doesn't exist — try the next strategy.
                if response.status_code == 404:
                    self._console.print(
                        f"[yellow]AccountManager:[/] Cleanup route not found: "
                        f"{method} {url} (404) — trying next strategy."
                    )
                    continue

            except Exception as exc:  # noqa: BLE001
                self._console.print(
                    f"[yellow]AccountManager warning:[/] Error trying "
                    f"{method} {url} for {account.username!r}: {exc}"
                )

        logging.warning(
            "AccountManager: could not delete account %r — all strategies exhausted.",
            account.username,
        )
        return False

    def _make_auth_header(self, account: TestAccount) -> dict[str, str]:
        """Build an auth header for *account* using the configured strategy.

        Supports bearer tokens (default), API keys, and custom headers.
        Cookie-based auth is handled separately via ``get_cookies()``.

        Args:
            account: The account whose token should be used.

        Returns:
            A header dict, or an empty dict if no token is available.
        """
        if not account.token:
            return {}

        auth_cfg: AuthConfig | None = self._config.auth
        if auth_cfg:
            strategy = auth_cfg.strategy
            if strategy == "bearer":
                return {"Authorization": f"Bearer {account.token}"}
            elif strategy == "apikey":
                return {"X-API-Key": account.token}
            elif strategy == "header":
                return {auth_cfg.header_name: account.token}
            elif strategy == "cookie":
                # Cookies are handled by get_cookies(); return empty headers.
                return {}

        # Default: bearer
        return {"Authorization": f"Bearer {account.token}"}

    def get_cookies(self, account: TestAccount) -> dict[str, str]:
        """Return a cookie dict for *account* if the strategy is ``cookie``.

        Args:
            account: The account whose token should be used as a cookie value.

        Returns:
            A ``{cookie_name: token}`` dict, or empty dict for non-cookie strategies.
        """
        auth_cfg: AuthConfig | None = self._config.auth
        if auth_cfg and auth_cfg.strategy == "cookie" and account.token:
            name = auth_cfg.cookie_name or "session"
            return {name: account.token}
        return {}

    # ── Private helpers ───────────────────────────────────────────────────────

    def _register_account(self, label: str) -> TestAccount:
        """Call the signup endpoint and return a populated :class:`TestAccount`.

        Args:
            label: Human-readable label used only in error messages (e.g.
                ``"UserA"``).

        Returns:
            A :class:`~securepro.models.TestAccount` populated with whatever
            the server returned.

        Raises:
            AccountCreationError: If the request fails or the server returns a
                non-2xx status code.
        """
        username = self._generate_username()
        password = self._generate_password()
        url = f"{self._config.base_url}{self._config.signup_endpoint}"

        try:
            response = self._client.post(
                url,
                json={"username": username, "password": password},
            )
        except httpx.HTTPError as exc:
            raise AccountCreationError(
                f"Network error during {label} signup at {url}: {exc}"
            ) from exc

        if response.status_code not in range(200, 300):
            raise AccountCreationError(
                f"{label} signup returned HTTP {response.status_code} from {url}. "
                f"Response body (truncated): {response.text[:200]}"
            )

        data: dict = {}
        try:
            data = response.json()
        except Exception:
            # Some servers return plain-text on success; that's acceptable as
            # long as the status was 2xx.
            pass

        token = self._extract_field(data, self._TOKEN_FIELDS)
        user_id = self._extract_field(data, self._USER_ID_FIELDS)

        return TestAccount(
            username=username,
            password=password,
            token=token,
            user_id=str(user_id) if user_id is not None else None,
        )

    # ── Static / class helpers ────────────────────────────────────────────────

    @staticmethod
    def _generate_username() -> str:
        """Return a unique username of the form ``securepro_test_{8-char-uuid}``."""
        short_id = str(uuid.uuid4()).replace("-", "")[:8]
        return f"securepro_test_{short_id}"

    @staticmethod
    def _generate_password(length: int = 16) -> str:
        """Return a random *length*-character password (letters + digits)."""
        alphabet = string.ascii_letters + string.digits
        return "".join(random.SystemRandom().choice(alphabet) for _ in range(length))

    @staticmethod
    def _extract_field(data: dict, candidates: tuple[str, ...]) -> Any | None:
        """Return the first matching value from *data* using *candidates* as keys.

        Args:
            data: Parsed JSON response body.
            candidates: Ordered sequence of key names to try.

        Returns:
            The value of the first matching key, or ``None`` if none match.
        """
        for key in candidates:
            if key in data:
                return data[key]
        return None

    def _atexit_cleanup(self) -> None:
        """Atexit handler: run cleanup if it has not already been performed."""
        if not self._cleaned_up:
            self.cleanup(registry=None)
