"""SecondOrderTester — detects second-order (stored/triggered) injection vulnerabilities.

Two-step approach:
  Step 1: Write injection payload into a resource via POST/PUT (inject all eligible fields).
  Step 2: Trigger the resource via GET/read endpoints and evaluate the response.

Uses InjectionTester's content signal evaluation logic.
All payloads validated through PayloadValidator before dispatch.
"""

from __future__ import annotations

import logging
import re
from typing import Literal

import httpx

from ..models import (
    Endpoint,
    Finding,
    InjectionConfig,
    ReproductionStep,
    ResourceFamily,
    TestAccount,
)
from .base_tester import BaseTester

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

SECOND_ORDER_FIELD_NAMES: frozenset[str] = frozenset({
    "name", "username", "email", "title", "description", "bio",
    "comment", "query", "search", "message", "body", "content",
    "text", "note", "subject", "label", "tag",
})

# Minimal SQL error patterns mirrored from InjectionTester.
SQL_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(r'sql syntax', re.IGNORECASE),
    re.compile(r'sqlite3?\.operationalerror', re.IGNORECASE),
    re.compile(r'ORA-\d{5}', re.IGNORECASE),
    re.compile(r'pg_query\(\)', re.IGNORECASE),
    re.compile(r'You have an error in your SQL syntax', re.IGNORECASE),
]


# ── SecondOrderTester ─────────────────────────────────────────────────────────


class SecondOrderTester(BaseTester):
    """Tests for second-order (stored/triggered) injection vulnerabilities.

    The tester follows a two-step approach for each resource family:

    1. **Inject** — POST a crafted body containing injection payloads in every
       field whose name appears in :data:`SECOND_ORDER_FIELD_NAMES`.
    2. **Trigger** — Retrieve the stored resource via a GET (or PUT) endpoint
       and inspect the response for SQL error patterns or unescaped XSS tags.

    If a content signal is detected in the trigger response a
    :class:`~securepro.models.Finding` is emitted and the created resource is
    cleaned up regardless of whether a finding was produced.

    All payloads are validated through
    :class:`~securepro.llm.payload_validator.PayloadValidator` before any
    request is dispatched.  When more than 30 % of payloads are blocked for a
    family, the family is skipped.
    """

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts: list[TestAccount] | None = None,
        auth_config=None,
        llm_provider=None,
        injection_config: InjectionConfig | None = None,
    ) -> None:
        """Initialise the SecondOrderTester.

        Args:
            base_url:         Root URL of the target application (trailing slash
                              stripped by the base class).
            client:           Shared :class:`httpx.Client` used for all HTTP
                              requests.
            accounts:         Test accounts; index 0 is UserA (the account used
                              to create and read resources).  At least one account
                              is required; families are skipped otherwise.
            llm_provider:     Optional LLM provider instance that exposes a
                              ``generate_payloads(injection_type)`` callable.
                              When ``None``, hardcoded fallback payloads are used.
            injection_config: Optional :class:`~securepro.models.InjectionConfig`
                              controlling payload limits and the ``second_order``
                              sub-config.
        """
        super().__init__(base_url, client, accounts, auth_config=auth_config)
        self.llm_provider = llm_provider
        self.injection_config: InjectionConfig | None = injection_config
        from ..llm.payload_validator import PayloadValidator
        self._validator = PayloadValidator()

    # ── Static helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _get_injectable_fields(body_template: dict) -> list[str]:
        """Return the keys of *body_template* that match :data:`SECOND_ORDER_FIELD_NAMES`.

        Args:
            body_template: A dict whose keys represent field names in a create
                           request body.

        Returns:
            A list of field names present in both *body_template* and
            :data:`SECOND_ORDER_FIELD_NAMES`.
        """
        return [key for key in body_template if key in SECOND_ORDER_FIELD_NAMES]

    @staticmethod
    def _build_probe_body(fields: list[str], payload: str) -> dict:
        """Build a request body that injects *payload* into every field in *fields*.

        Fields not in *fields* receive the placeholder string ``"test"`` so that
        the server-side schema validation is satisfied.

        Args:
            fields:  The field names that should carry the injection payload.
            payload: The raw payload string to embed.

        Returns:
            A dict mapping every field name to either *payload* (for injectable
            fields) or ``"test"`` (for all other standard placeholder fields).
        """
        # Start with placeholder values for all standard injectable field names.
        body: dict[str, str] = {f: "test" for f in SECOND_ORDER_FIELD_NAMES}
        # Override injectable fields with the actual payload.
        for field in fields:
            body[field] = payload
        return body

    # ── Payload acquisition ───────────────────────────────────────────────────

    _FALLBACK_PAYLOADS: dict[str, list[str]] = {
        "sql": ["' OR '1'='1", "'; --", "1' AND SLEEP(5)--"],
        "xss": ["<img src=x id=securepro-xss>"],
        "command": ["$(sleep 5)", "; sleep 5;"],
        "second_order": [
            "'; DROP TABLE--",
            "<script>alert(1)</script>",
            "$(id)",
        ],
    }

    def _get_payloads(self, injection_type: str) -> list[str]:
        """Return payloads for *injection_type*, using the LLM when available.

        When an LLM provider is configured its ``generate_payloads`` method is
        called for the ``"second_order"`` injection type.  Otherwise the small
        hardcoded fallback list is returned.

        Args:
            injection_type: The injection category key (e.g. ``"second_order"``,
                            ``"sql"``, ``"xss"``, ``"command"``).

        Returns:
            A list of raw payload strings before validation.
        """
        if self.llm_provider is not None:
            return self.llm_provider.generate_payloads("second_order")
        return list(self._FALLBACK_PAYLOADS.get(injection_type, []))

    # ── Response evaluation ───────────────────────────────────────────────────

    @staticmethod
    def _evaluate_response(response_text: str) -> tuple[str | None, bool]:
        """Inspect *response_text* for injection content signals.

        Checks for:

        * SQL error patterns from :data:`SQL_ERROR_PATTERNS`.
        * Unescaped ``<img`` or ``<script`` tags (XSS markers).

        Args:
            response_text: The full response body as a string.

        Returns:
            A ``(injection_type, has_signal)`` tuple where *injection_type* is
            one of ``"sql"``, ``"xss"``, or ``None``, and *has_signal* is
            ``True`` when a pattern was matched.
        """
        # SQL error check.
        for pattern in SQL_ERROR_PATTERNS:
            if pattern.search(response_text):
                return "sql", True

        # XSS check — look for unescaped angle-bracket HTML tags.
        if "<img" in response_text and "&lt;" not in response_text:
            return "xss", True
        if "<script" in response_text and "&lt;" not in response_text:
            return "xss", True

        return None, False

    # ── Auth helper ───────────────────────────────────────────────────────────

    def _build_auth_header(self, account: TestAccount | None) -> dict[str, str]:
        """Build an auth header for *account* using the configured strategy.

        Delegates to :meth:`BaseTester.make_auth_header` which supports
        bearer, apikey, cookie, and custom header strategies.
        """
        if account is None:
            return {}
        return self.make_auth_header(account)

    # ── Family runner ─────────────────────────────────────────────────────────

    def _test_family(self, family: ResourceFamily) -> list[Finding]:
        """Execute the two-step second-order injection test for *family*.

        Steps:

        1. Guard checks (create endpoint, config enabled, accounts).
        2. Acquire and validate payloads; skip the family if >30 % are blocked.
        3. Determine injectable fields from a minimal template body.
        4. For each payload:

           a. Build a probe body and POST it to the create endpoint as UserA.
           b. Extract the resource ID from the write response.
           c. For each available read/update trigger endpoint, send the
              corresponding GET or PUT and evaluate the response.
           d. Emit a :class:`~securepro.models.Finding` for every content signal
              detected.
           e. DELETE the created resource (cleanup regardless of findings).

        Args:
            family: The :class:`~securepro.models.ResourceFamily` to test.

        Returns:
            A list of :class:`~securepro.models.Finding` objects.  An empty list
            means no vulnerability signal was detected for this family.
        """
        findings: list[Finding] = []
        config = self.injection_config or InjectionConfig()

        # ── 1. Skip conditions ────────────────────────────────────────────────
        if family.create is None:
            logger.debug(
                "SecondOrderTester: no create endpoint for family '%s' — skipping.",
                family.base_path,
            )
            return findings

        if not config.second_order.enabled:
            logger.debug(
                "SecondOrderTester: second_order.enabled=False — skipping family '%s'.",
                family.base_path,
            )
            return findings

        if not self.accounts:
            logger.warning(
                "SecondOrderTester: no test accounts available — "
                "at least UserA is required; skipping family '%s'.",
                family.base_path,
            )
            return findings

        user_a: TestAccount = self.accounts[0]
        user_a_auth = self._build_auth_header(user_a)

        # ── 2. Payload acquisition and validation ─────────────────────────────
        raw_payloads = self._get_payloads("second_order")
        safe_payloads, blocked_payloads = self._validator.filter(raw_payloads)

        if self._validator.check_block_ratio(safe_payloads, blocked_payloads, family.base_path):
            logger.error(
                "SecondOrderTester: >30%% of payloads blocked for family '%s' — skipping.",
                family.base_path,
            )
            return findings

        # Cap to configured maximum.
        safe_payloads = safe_payloads[: config.max_payloads_per_endpoint]

        # ── 3. Determine injectable fields ────────────────────────────────────
        # Build a minimal template that names the fields we expect to submit.
        template_body: dict[str, str] = {f: "test" for f in SECOND_ORDER_FIELD_NAMES}
        injectable_fields = self._get_injectable_fields(template_body)

        if not injectable_fields:
            logger.debug(
                "SecondOrderTester: no injectable fields found for family '%s' — skipping.",
                family.base_path,
            )
            return findings

        # Collect trigger endpoints: read (GET) and update (PUT/PATCH).
        trigger_endpoints: list[Endpoint] = []
        if family.read is not None:
            trigger_endpoints.append(family.read)
        if family.update is not None:
            trigger_endpoints.append(family.update)

        if not trigger_endpoints:
            logger.debug(
                "SecondOrderTester: no trigger endpoints for family '%s' — skipping.",
                family.base_path,
            )
            return findings

        # ── 4. Per-payload probe loop ─────────────────────────────────────────
        for payload in safe_payloads:
            probe_body = _build_probe_body_helper(injectable_fields, payload)
            create_url = self.base_url + family.create.path

            # a. POST the probe body as UserA.
            write_response = self._request(
                "POST",
                create_url,
                headers=user_a_auth,
                json=probe_body,
            )

            if write_response is None:
                logger.debug(
                    "SecondOrderTester: write request to '%s' failed (None) — "
                    "skipping payload %r.",
                    family.create.path,
                    payload,
                )
                continue

            if not (200 <= write_response.status_code < 300):
                logger.debug(
                    "SecondOrderTester: write request to '%s' returned HTTP %d — "
                    "skipping payload %r.",
                    family.create.path,
                    write_response.status_code,
                    payload,
                )
                continue

            # b. Extract the resource ID so we can read/update it back.
            from .idor_tester import IDORTester as _IDORTester
            resource_id: str | None = _IDORTester._extract_id(write_response)

            if resource_id is None:
                logger.debug(
                    "SecondOrderTester: could not extract resource ID from '%s' "
                    "write response — skipping payload %r.",
                    family.create.path,
                    payload,
                )
                # Still attempt cleanup via list endpoint (best-effort).
                _cleanup_resource(self, family, None, user_a_auth)
                continue

            payload_findings: list[Finding] = []

            # c. Trigger each read/update endpoint and evaluate.
            for trigger_ep in trigger_endpoints:
                resource_path = _IDORTester._make_resource_url(trigger_ep.path, resource_id)
                trigger_url = self.base_url + resource_path
                trigger_method = trigger_ep.method.upper()

                trigger_kwargs: dict = {"headers": user_a_auth}
                trigger_body: dict | None = None
                if trigger_method in ("PUT", "PATCH"):
                    trigger_body = probe_body
                    trigger_kwargs["json"] = trigger_body

                trigger_response = self._request(trigger_method, trigger_url, **trigger_kwargs)

                if trigger_response is None:
                    logger.debug(
                        "SecondOrderTester: trigger request %s '%s' returned None — "
                        "skipping.",
                        trigger_method,
                        resource_path,
                    )
                    continue

                # d. Evaluate the trigger response.
                injection_type, has_signal = self._evaluate_response(trigger_response.text)

                if not has_signal or injection_type is None:
                    continue

                # Map injection type to severity.
                severity: Literal["critical", "high", "medium", "low", "info"]
                if injection_type == "sql":
                    severity = "critical"
                else:
                    # xss or command signal
                    severity = "high"

                payload_findings.append(Finding(
                    title=f"Second-Order Injection ({injection_type.upper()})",
                    severity=severity,
                    category="injection",
                    affected_endpoint=f"{trigger_method} {resource_path}",
                    description=(
                        f"A payload written to '{family.create.path}' via POST was "
                        f"later retrieved from '{trigger_method} {resource_path}' and "
                        f"triggered a {injection_type.upper()} content signal in the "
                        f"response body.  The server appears to store and subsequently "
                        f"process or render user-supplied input without sanitisation, "
                        f"enabling a second-order injection attack."
                    ),
                    reproduction=ReproductionStep(
                        method="POST",
                        url=create_url,
                        headers={
                            "Content-Type": "application/json",
                            **user_a_auth,
                        },
                        body=probe_body,
                        expected_result=(
                            f"Payload is sanitised before storage; "
                            f"{trigger_method} {resource_path} returns clean output."
                        ),
                        actual_result=(
                            f"HTTP {trigger_response.status_code} from "
                            f"{trigger_method} {resource_path} — "
                            f"{injection_type.upper()} content signal detected in "
                            f"response body (first 200 chars): "
                            f"{trigger_response.text[:200]!r}"
                        ),
                    ),
                    recommendation=(
                        "Sanitise and validate all user-supplied input at the point of "
                        "storage, not only at the point of output.  For SQL injection: "
                        "use parameterised queries.  For XSS: HTML-encode stored content "
                        "before rendering and apply a strict Content-Security-Policy."
                    ),
                ))

            findings.extend(payload_findings)

            # e. Cleanup — delete the created resource regardless of findings.
            _cleanup_resource(self, family, resource_id, user_a_auth)

        return findings

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run second-order injection tests against discovered resource families.

        Families are derived from *endpoints* using the same grouping logic as
        :class:`~securepro.testers.idor_tester.IDORTester`.  The
        ``second_order.enabled`` flag in
        :class:`~securepro.models.InjectionConfig` must be ``True`` (the
        default) for any tests to run.

        Args:
            endpoints: All discovered or configured API endpoints for the target
                       application.

        Returns:
            A flat list of :class:`~securepro.models.Finding` objects ordered by
            the sequence in which they were discovered.
        """
        config = self.injection_config or InjectionConfig()

        if not config.second_order.enabled:
            logger.debug("SecondOrderTester: second_order.enabled=False — no tests run.")
            return []

        from .idor_tester import IDORTester
        helper = IDORTester(self.base_url, self.http, self.accounts)
        families = helper._group_into_families(endpoints)

        if not families:
            self.console.log(
                "[dim]SecondOrderTester: no resource families detected, skipping.[/dim]"
            )
            return []

        all_findings: list[Finding] = []
        for family in families:
            try:
                findings = self._test_family(family)
                all_findings.extend(findings)
            except Exception as exc:
                logger.warning(
                    "SecondOrderTester: error on %s: %s",
                    family.base_path,
                    exc,
                )

        return all_findings


# ── Module-level helpers (not methods, avoids cluttering the class) ───────────


def _build_probe_body_helper(fields: list[str], payload: str) -> dict:
    """Build a probe body with *payload* injected into every field in *fields*.

    All other keys from :data:`SECOND_ORDER_FIELD_NAMES` receive the placeholder
    string ``"test"``.

    This mirrors :meth:`SecondOrderTester._build_probe_body` and is extracted
    here for use inside :meth:`SecondOrderTester._test_family` where calling
    ``self._build_probe_body`` on a static method would be unnecessarily verbose.

    Args:
        fields:  Field names that should carry the injection payload.
        payload: The raw payload string.

    Returns:
        A dict ready for use as a JSON request body.
    """
    body: dict[str, str] = {f: "test" for f in SECOND_ORDER_FIELD_NAMES}
    for field in fields:
        body[field] = payload
    return body


def _cleanup_resource(
    tester: SecondOrderTester,
    family: ResourceFamily,
    resource_id: str | None,
    auth_header: dict[str, str],
) -> None:
    """Attempt to DELETE *resource_id* from *family* as the authenticated user.

    When *resource_id* is ``None`` or the family has no delete endpoint the
    function returns silently.  Network or non-2xx responses are logged at
    DEBUG level but do not raise exceptions.

    Args:
        tester:       The :class:`SecondOrderTester` instance (used to issue
                      the HTTP request).
        family:       The resource family whose delete endpoint to call.
        resource_id:  The ID of the resource to delete; ``None`` is a no-op.
        auth_header:  Authorization header dict for the owning account.
    """
    if resource_id is None or family.delete is None:
        return

    from .idor_tester import IDORTester as _IDORTester
    delete_path = _IDORTester._make_resource_url(family.delete.path, resource_id)
    delete_url = tester.base_url + delete_path

    delete_response = tester._request("DELETE", delete_url, headers=auth_header)

    if delete_response is None:
        logger.debug(
            "SecondOrderTester: cleanup DELETE for resource '%s' at '%s' "
            "failed (None response).",
            resource_id,
            delete_path,
        )
    elif not (200 <= delete_response.status_code < 300):
        logger.debug(
            "SecondOrderTester: cleanup DELETE for resource '%s' at '%s' "
            "returned HTTP %d.",
            resource_id,
            delete_path,
            delete_response.status_code,
        )
