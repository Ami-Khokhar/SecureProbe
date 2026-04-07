"""IDORTester — tests for Insecure Direct Object Reference vulnerabilities.

Two-stage approach:
  Stage 1: Create resources as UserA, register in ResourceRegistry.
  Stage 2: Attempt cross-user read/update/delete as UserB.

Severity:
  - UserB reads   UserA's resource (200) → High
  - UserB updates UserA's resource (200) → Critical
  - UserB deletes UserA's resource (200) → Critical
  - Unexpected non-2xx response         → Medium
  - 401 response                        → skip (agent misconfiguration, not a finding)
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx
from rich.console import Console

from ..models import (
    Endpoint,
    EndpointMap,
    Finding,
    IDORConfig,
    ReproductionStep,
    ResourceFamily,
    TestAccount,
    TrackedResource,
)
from ..result_collector import ResourceRegistry
from .base_tester import BaseTester

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

RESOURCE_PARAM_PATTERNS: list[re.Pattern] = [
    re.compile(r'/:(\w+[Ii][Dd]\w*)', re.IGNORECASE),      # Express :id, :userId, :postId
    re.compile(r'/\{(\w+[Ii][Dd]\w*)\}', re.IGNORECASE),   # FastAPI/OpenAPI {id}, {userId}
    re.compile(r'/\[(\w+[Ii][Dd]\w*)\]', re.IGNORECASE),   # Next.js [id], [postId]
    re.compile(r'/:(id|uuid|slug)\b', re.IGNORECASE),       # generic :id, :uuid, :slug
    re.compile(r'/\{(id|uuid|slug)\}', re.IGNORECASE),      # generic {id}, {uuid}, {slug}
]

PLACEHOLDER_CREATE_BODY: dict = {
    "name": "securepro_test_resource",
    "title": "SecureProbe Test Resource",
    "content": "Created by SecureProbe IDOR test. Safe to delete.",
    "description": "SecureProbe IDOR test resource",
}


# ── IDORTester ────────────────────────────────────────────────────────────────

class IDORTester(BaseTester):
    """Tests for Insecure Direct Object Reference (IDOR) vulnerabilities.

    Uses a two-stage approach:
      Stage 1 — Create resources as UserA and register them in the ResourceRegistry.
      Stage 2 — Attempt cross-user read, update, and delete operations as UserB.

    Findings are emitted only when UserB succeeds in accessing UserA's resource.
    A 401 response is treated as an agent misconfiguration, not a security finding.
    A 403 or 404 response is treated as correct server behaviour — no finding.
    """

    def __init__(
        self,
        base_url: str,
        client: httpx.Client,
        accounts: list[TestAccount] | None = None,
        auth_config=None,
        registry: ResourceRegistry | None = None,
        idor_config: IDORConfig | None = None,
    ) -> None:
        """Initialise the IDORTester.

        Args:
            base_url:    Root URL of the target application (trailing slash stripped).
            client:      Shared :class:`httpx.Client` used for all HTTP requests.
            accounts:    Two test accounts; index 0 is UserA (creator), index 1 is UserB
                         (attacker). If fewer than two accounts are provided the tester
                         will skip all families with a warning.
            auth_config: Optional auth configuration for pre-existing tokens.
            registry:    Optional :class:`ResourceRegistry` instance for tracking
                         resources created during the test run.
            idor_config: Optional :class:`IDORConfig` controlling auto-detect behaviour
                         and explicit resource base-path lists.
        """
        super().__init__(base_url=base_url, client=client, accounts=accounts, auth_config=auth_config)
        self.registry: ResourceRegistry | None = registry
        self.idor_config: IDORConfig = idor_config or IDORConfig()

    # ── Endpoint inspection ───────────────────────────────────────────────────

    @staticmethod
    def _is_resource_endpoint(endpoint: Endpoint) -> bool:
        """Return True if *endpoint.path* contains a resource-identifier parameter.

        Checks the path against every pattern in :data:`RESOURCE_PARAM_PATTERNS`.

        Args:
            endpoint: The :class:`~securepro.models.Endpoint` to inspect.

        Returns:
            ``True`` when at least one pattern matches; ``False`` otherwise.
        """
        for pattern in RESOURCE_PARAM_PATTERNS:
            if pattern.search(endpoint.path):
                return True
        return False

    # ── Family grouping ───────────────────────────────────────────────────────

    @staticmethod
    def _strip_param_segments(path: str) -> str:
        """Return *path* with all parameter placeholders removed.

        Strips Express ``/:param``, OpenAPI ``/{param}``, and Next.js ``/[param]``
        style segments so that ``/api/posts/{id}/comments/{commentId}`` becomes
        ``/api/posts/comments``.

        Args:
            path: Raw endpoint path string.

        Returns:
            The base path with all parameter segments removed.
        """
        # Remove /:param style segments
        path = re.sub(r'/:[^/]+', '', path)
        # Remove /{param} style segments
        path = re.sub(r'/\{[^}]+\}', '', path)
        # Remove /[param] style segments
        path = re.sub(r'/\[[^\]]+\]', '', path)
        return path or '/'

    @staticmethod
    def _group_into_families(endpoints: list[Endpoint]) -> list[ResourceFamily]:
        """Group *endpoints* into :class:`~securepro.models.ResourceFamily` objects.

        Two endpoints belong to the same family when they share the same base path
        (the path with all parameter placeholders stripped).  For example,
        ``GET /api/posts/{id}`` and ``DELETE /api/posts/{id}`` both reduce to the
        base path ``/api/posts`` and are therefore grouped together.

        Only families that have **at least** a create (POST, no param) endpoint
        **and** at least one of read/update/delete are returned.

        Args:
            endpoints: Full list of discovered endpoints.

        Returns:
            A list of :class:`~securepro.models.ResourceFamily` objects that meet
            the minimum-endpoint requirement.
        """
        # Map base_path → dict of method → Endpoint
        families: dict[str, dict[str, Endpoint]] = {}

        for ep in endpoints:
            base = IDORTester._strip_param_segments(ep.path)
            if base not in families:
                families[base] = {}
            # Normalise method to upper-case
            method = ep.method.upper()
            # For update, prefer PATCH if PUT is already stored (or vice versa);
            # store as "UPDATE" key so we can query it uniformly later.
            if method in ("PUT", "PATCH"):
                # Keep the first one encountered; a second PUT/PATCH overrides only
                # if no entry yet, so we store under the actual method name but also
                # register under "UPDATE" for family assembly.
                families[base].setdefault("UPDATE", ep)
                families[base][method] = ep
            else:
                families[base][method] = ep

        result: list[ResourceFamily] = []

        for base_path, method_map in families.items():
            # Create endpoint: POST with no path-param in path
            create_ep: Endpoint | None = None
            raw_post = method_map.get("POST")
            if raw_post is not None:
                # Only treat it as a create endpoint if the path has NO param placeholder
                if not IDORTester._is_resource_endpoint(raw_post):
                    create_ep = raw_post

            read_ep: Endpoint | None = method_map.get("GET")
            # read must have a param placeholder
            if read_ep is not None and not IDORTester._is_resource_endpoint(read_ep):
                read_ep = None

            update_ep: Endpoint | None = method_map.get("UPDATE")
            if update_ep is not None and not IDORTester._is_resource_endpoint(update_ep):
                update_ep = None

            delete_ep: Endpoint | None = method_map.get("DELETE")
            if delete_ep is not None and not IDORTester._is_resource_endpoint(delete_ep):
                delete_ep = None

            # Minimum requirement: a create endpoint plus at least one of the rest
            if create_ep is None:
                continue
            if read_ep is None and update_ep is None and delete_ep is None:
                continue

            result.append(
                ResourceFamily(
                    base_path=base_path,
                    create=create_ep,
                    read=read_ep,
                    update=update_ep,
                    delete=delete_ep,
                )
            )

        return result

    # ── ID extraction ─────────────────────────────────────────────────────────

    @staticmethod
    def _extract_id(response: httpx.Response) -> str | None:
        """Attempt to extract a resource ID from a create-response.

        Tries three strategies in order:

        1. Parse the JSON body and look for well-known ID field names
           (``id``, ``_id``, ``uuid``, ``ID``, ``resourceId``, ``resource_id``).
        2. Read the ``Location`` response header and return its last path segment.
        3. Return ``None`` when both strategies fail.

        Args:
            response: The HTTP response returned by the create (POST) request.

        Returns:
            The resource ID string, or ``None`` if it cannot be determined.
        """
        # Strategy 1: JSON body
        try:
            body: Any = response.json()
            if isinstance(body, dict):
                for field in ("id", "_id", "uuid", "ID", "resourceId", "resource_id"):
                    value = body.get(field)
                    if value is not None:
                        return str(value)
        except Exception:
            pass

        # Strategy 2: Location header
        location = response.headers.get("Location") or response.headers.get("location")
        if location:
            # Extract the last non-empty path segment
            segment = location.rstrip("/").rsplit("/", 1)[-1]
            if segment:
                return segment

        return None

    # ── URL construction ──────────────────────────────────────────────────────

    @staticmethod
    def _make_resource_url(endpoint_path: str, resource_id: str) -> str:
        """Build the URL path for a resource-specific endpoint.

        Replaces all path-parameter placeholders in *endpoint_path* with the
        actual *resource_id* string:

        * Express ``/:paramName``    → ``/<resource_id>``
        * OpenAPI ``/{paramName}``   → ``/<resource_id>``
        * Next.js ``/[paramName]``   → ``/<resource_id>``

        Args:
            endpoint_path: The raw endpoint path string containing placeholders.
            resource_id:   The actual resource identifier to substitute in.

        Returns:
            The path with all parameter placeholders replaced by *resource_id*.
        """
        # Replace /:paramName
        path = re.sub(r'/:[^/]+', f'/{resource_id}', endpoint_path)
        # Replace /{paramName}
        path = re.sub(r'/\{[^}]+\}', f'/{resource_id}', path)
        # Replace /[paramName]
        path = re.sub(r'/\[[^\]]+\]', f'/{resource_id}', path)
        return path

    # ── Auth helpers ──────────────────────────────────────────────────────────

    def _build_auth_header(self, account: TestAccount | None) -> dict[str, str]:
        """Build an auth header for *account* using the configured strategy.

        Delegates to :meth:`BaseTester.make_auth_header` which supports
        bearer, apikey, cookie, and custom header strategies.
        """
        if account is None:
            return {}
        return self.make_auth_header(account)

    # ── Cross-user access testing ─────────────────────────────────────────────

    def _test_cross_user_access(
        self,
        family: ResourceFamily,
        resource_id: str,
    ) -> list[Finding]:
        """Attempt to access UserA's resource as UserB and emit findings.

        For each of read (GET), update (PUT/PATCH), and delete (DELETE), if the
        corresponding endpoint exists in *family*, one request is sent authenticated
        as UserB.  The response status drives the finding severity:

        * ``401``         → skip (likely UserB token issue; not a security finding).
        * ``403 / 404``   → no finding (server correctly denied access).
        * ``2xx``         → finding emitted (read=High, update=Critical, delete=Critical).
        * Other status    → Medium finding ("Unexpected response to cross-user access attempt").

        Args:
            family:      The :class:`~securepro.models.ResourceFamily` being tested.
            resource_id: The ID of the resource created by UserA.

        Returns:
            A (possibly empty) list of :class:`~securepro.models.Finding` objects.
        """
        findings: list[Finding] = []

        # UserB is accounts[1]
        user_b: TestAccount | None = self.accounts[1] if self.accounts and len(self.accounts) >= 2 else None
        auth_header = self._build_auth_header(user_b)

        operations: list[tuple[str, Endpoint | None, str, str]] = [
            (
                "GET",
                family.read,
                "high",
                "IDOR: UserB can read UserA's resource",
            ),
            (
                "PUT",
                family.update,
                "critical",
                "IDOR: UserB can update UserA's resource",
            ),
            (
                "DELETE",
                family.delete,
                "critical",
                "IDOR: UserB can delete UserA's resource",
            ),
        ]

        for method, endpoint, severity, title in operations:
            if endpoint is None:
                continue

            # Determine the actual HTTP method from the stored endpoint (could be PATCH)
            actual_method = endpoint.method.upper()
            resource_path = self._make_resource_url(endpoint.path, resource_id)
            full_url = self.base_url + resource_path

            # Build request kwargs
            request_kwargs: dict[str, Any] = {"headers": auth_header}
            request_body: dict | None = None
            if actual_method in ("PUT", "PATCH"):
                request_body = PLACEHOLDER_CREATE_BODY
                request_kwargs["json"] = request_body

            response = self._request(actual_method, full_url, **request_kwargs)

            if response is None:
                # Network error or cap reached — skip silently
                continue

            status = response.status_code

            # 401 → skip; treat as agent misconfiguration, not a vulnerability
            if status == 401:
                self.console.log(
                    f"[dim]IDORTester: {actual_method} {resource_path} returned 401 "
                    f"(UserB token issue) — skipping.[/dim]"
                )
                continue

            # 403 or 404 → correct server behaviour
            if status in (403, 404):
                continue

            # 2xx → vulnerability confirmed
            if 200 <= status < 300:
                operation_label = {
                    "GET": "read",
                    "PUT": "update",
                    "PATCH": "update",
                    "DELETE": "delete",
                }.get(actual_method, actual_method.lower())

                description = (
                    f"UserB ('{user_b.username if user_b else 'unknown'}') "
                    f"successfully performed a cross-user {operation_label} on a resource "
                    f"owned by UserA at '{resource_path}'. "
                    f"The server responded with HTTP {status}, indicating the access "
                    "control check is absent or insufficient."
                )
                recommendation = (
                    "Enforce object-level authorisation on every endpoint that operates "
                    "on a specific resource.  The server must verify that the authenticated "
                    "user is the owner of (or has explicit permission to access) the "
                    "requested resource before processing the request."
                )
                reproduction = ReproductionStep(
                    method=actual_method,
                    url=full_url,
                    headers=auth_header,
                    body=request_body,
                    expected_result="403 Forbidden or 404 Not Found (access denied for non-owner)",
                    actual_result=f"HTTP {status} — cross-user {operation_label} succeeded",
                )
                findings.append(
                    Finding(
                        title=title,
                        severity=severity,  # type: ignore[arg-type]
                        category="IDOR",
                        affected_endpoint=f"{actual_method} {resource_path}",
                        description=description,
                        reproduction=reproduction,
                        recommendation=recommendation,
                    )
                )

            else:
                # Unexpected non-2xx, non-401/403/404 status
                description = (
                    f"Unexpected HTTP {status} response received when UserB attempted a "
                    f"cross-user {actual_method} on '{resource_path}'. "
                    "This may indicate an error in access control logic or an unhandled "
                    "server error path worth investigating."
                )
                recommendation = (
                    "Investigate the non-standard response code.  Ensure the server "
                    "returns a well-defined 403 Forbidden (or 404 Not Found) for all "
                    "unauthorised resource access attempts."
                )
                reproduction = ReproductionStep(
                    method=actual_method,
                    url=full_url,
                    headers=auth_header,
                    body=request_body,
                    expected_result="403 Forbidden or 404 Not Found",
                    actual_result=f"HTTP {status} — unexpected response",
                )
                findings.append(
                    Finding(
                        title="IDOR: Unexpected response to cross-user access attempt",
                        severity="medium",
                        category="IDOR",
                        affected_endpoint=f"{actual_method} {resource_path}",
                        description=description,
                        reproduction=reproduction,
                        recommendation=recommendation,
                    )
                )

        return findings

    # ── Family runner ─────────────────────────────────────────────────────────

    def _run_family(self, family: ResourceFamily) -> list[Finding]:
        """Execute a full IDOR test cycle for a single :class:`ResourceFamily`.

        The cycle is:

        1. Skip-condition checks (config, missing create endpoint, account count).
        2. Stage 1 — Create the resource as UserA.
        3. Stage 2 — Attempt cross-user access as UserB.
        4. Cleanup  — Delete the resource as UserA.

        Args:
            family: The :class:`~securepro.models.ResourceFamily` to test.

        Returns:
            A list of :class:`~securepro.models.Finding` objects discovered during
            Stage 2.  An empty list means no vulnerability was confirmed.
        """
        # ── 1. Skip conditions ────────────────────────────────────────────────
        if not self.idor_config.auto_detect:
            if family.base_path not in self.idor_config.resources:
                logger.debug(
                    "IDORTester: auto_detect=False and '%s' not in explicit resources list "
                    "— skipping family.",
                    family.base_path,
                )
                return []

        if family.create is None:
            self.console.log(
                f"[yellow]IDORTester: no create endpoint for family "
                f"'{family.base_path}' — skipping.[/yellow]"
            )
            return []

        if self.accounts is None or len(self.accounts) < 2:
            self.console.log(
                "[yellow]IDORTester: fewer than 2 test accounts available — "
                "IDOR test requires both UserA and UserB, skipping.[/yellow]"
            )
            return []

        user_a: TestAccount = self.accounts[0]
        user_b: TestAccount = self.accounts[1]
        user_a_auth = self._build_auth_header(user_a)

        # ── 2. Stage 1: Create resource as UserA ──────────────────────────────
        create_url = self.base_url + family.create.path
        create_response = self._request(
            "POST",
            create_url,
            headers=user_a_auth,
            json=PLACEHOLDER_CREATE_BODY,
        )

        if create_response is None:
            self.console.log(
                f"[yellow]IDORTester: create request to '{family.create.path}' "
                f"failed (network error or cap reached) — skipping family.[/yellow]"
            )
            return []

        if not (200 <= create_response.status_code < 300):
            self.console.log(
                f"[yellow]IDORTester: create request to '{family.create.path}' "
                f"returned HTTP {create_response.status_code} — skipping family.[/yellow]"
            )
            return []

        resource_id = self._extract_id(create_response)
        if resource_id is None:
            self.console.log(
                f"[yellow]IDORTester: could not extract resource ID from create "
                f"response at '{family.create.path}' — skipping family.[/yellow]"
            )
            return []

        # Register in the resource registry (if available)
        if self.registry is not None:
            tracked = TrackedResource(
                resource_id=resource_id,
                create_endpoint=family.create.path,
                read_endpoint=family.read.path if family.read else None,
                update_endpoint=family.update.path if family.update else None,
                delete_endpoint=family.delete.path if family.delete else None,
                created_by="user_a",
                deleted=False,
            )
            self.registry.register(tracked)

        # ── 3. Stage 2: Cross-user access as UserB ────────────────────────────
        findings = self._test_cross_user_access(family, resource_id)

        # ── 4. Cleanup: Delete resource as UserA ──────────────────────────────
        if family.delete is not None:
            delete_path = self._make_resource_url(family.delete.path, resource_id)
            delete_url = self.base_url + delete_path
            delete_response = self._request(
                "DELETE",
                delete_url,
                headers=user_a_auth,
            )

            if delete_response is not None and 200 <= delete_response.status_code < 300:
                if self.registry is not None:
                    self.registry.mark_deleted(resource_id)
            else:
                status_info = (
                    f"HTTP {delete_response.status_code}"
                    if delete_response is not None
                    else "network error"
                )
                self.console.log(
                    f"[yellow]IDORTester: cleanup DELETE for resource '{resource_id}' "
                    f"at '{delete_path}' failed ({status_info}). "
                    f"Resource left in registry as undeleted.[/yellow]"
                )

        return findings

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run IDOR tests against the provided *endpoints*.

        Discovers resource families from *endpoints*, then tests each family
        for Insecure Direct Object Reference vulnerabilities using a two-stage
        create-then-cross-access approach.

        Args:
            endpoints: All discovered or configured API endpoints for the target
                       application.

        Returns:
            A list of :class:`~securepro.models.Finding` objects for every IDOR
            vulnerability confirmed during the test run.
        """
        all_findings: list[Finding] = []
        families = self._group_into_families(endpoints)
        if not families:
            self.console.log("[dim]IDORTester: no resource families detected, skipping.[/dim]")
            return []
        for family in families:
            try:
                findings = self._run_family(family)
                all_findings.extend(findings)
            except Exception as exc:
                self.console.log(
                    f"[yellow]IDORTester: error testing {family.base_path}: {exc}[/yellow]"
                )
        return all_findings
