"""Data models for SecureProbe.

This module defines all Pydantic input-config models and dataclass result/
intermediate types used throughout the SecureProbe pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field, field_validator
import uuid


# ── Pydantic input config ─────────────────────────────────────────────────────

@dataclass
class RateLimitConfig:
    """Configuration for the rate-limit tester."""

    endpoints: list[str] = field(default_factory=list)
    """Explicit endpoint paths to test.  Empty list means auto-detect."""

    requests_per_burst: int = 20
    """Total number of rapid-fire requests to send per endpoint."""

    burst_window_ms: int = 5000
    """Target window (milliseconds) within which all burst requests should land."""

    expect_429_after: int = 5
    """First 429 must arrive at or before this request number to be considered passing."""


class RouteConfig(BaseModel):
    """Configuration for a single API route to be tested."""

    path: str
    method: str
    auth_required: bool = False
    description: str = ""


class IDORConfig(BaseModel):
    """Configuration for the IDOR tester."""

    resources: list[str] = Field(default_factory=list)  # explicit resource base paths
    auto_detect: bool = True


class SlackConfig(BaseModel):
    """Slack Incoming Webhook notification config."""
    webhook_url: str
    on: list[str] = Field(default_factory=lambda: ["threshold_breached", "failed"])
    # valid on values: "completed", "threshold_breached", "failed"


class WebhookConfig(BaseModel):
    """Generic webhook notification config."""
    url: str
    on: list[str] = Field(default_factory=lambda: ["threshold_breached", "failed"])


class GitlabConfig(BaseModel):
    """GitLab MR comment and issue-creation notification config."""
    token: str = ""
    """GitLab personal or CI job token.  Falls back to ``$GITLAB_TOKEN`` env var."""
    project_id: str | int = ""
    """Numeric GitLab project ID.  Falls back to ``$CI_PROJECT_ID`` env var."""
    mr_iid: str | int | None = None
    """Merge-request internal ID.  Falls back to ``$CI_MERGE_REQUEST_IID`` env var."""
    gitlab_url: str = "https://gitlab.com"
    """GitLab instance base URL."""
    create_issues_for: str | None = "high"
    """Create GitLab issues for findings at or above this severity (critical/high/medium/low).
    Set to None to disable issue creation."""
    on: list[str] = Field(default_factory=lambda: ["completed", "threshold_breached", "failed"])


class NotifyConfig(BaseModel):
    """Notification configuration for a SecureProbe run."""
    slack: SlackConfig | None = None
    webhook: WebhookConfig | None = None
    gitlab: GitlabConfig | None = None


class DOMXSSConfig(BaseModel):
    """DOM-based XSS tester configuration."""
    enabled: bool = False
    browser: str = "chromium"  # chromium | firefox | webkit
    timeout_ms: int = 5000


class LLMAnalysisConfig(BaseModel):
    """LLM-powered endpoint analysis configuration.

    When enabled, an LLM call enriches each discovered endpoint with
    sensitivity classification, data categories, testing recommendations,
    and attack scenarios *before* the tester pipeline runs.  The enrichment
    is advisory — testers still run their full logic; the extra context
    helps them generate smarter payloads and produce richer reports.
    """

    enabled: bool = False
    """Opt-in.  Set to ``True`` to enable LLM endpoint analysis."""

    cache: bool = True
    """Cache analysis results between runs so the LLM call is skipped
    when the endpoint list and context haven't changed."""

    cache_dir: str = ".securepro_cache"
    """Directory where cached analysis JSON files are stored."""

    context: str = ""
    """Free-form business context the LLM uses for smarter classification.
    Example: ``'This is a fintech API handling user accounts and payments.'``"""


class BlindSQLConfig(BaseModel):
    """Blind SQL injection tester configuration."""
    enabled: bool = True
    probe_count: int = 5


class SecondOrderConfig(BaseModel):
    """Second-order injection tester configuration."""
    enabled: bool = True
    write_read_pairs: list[dict] = Field(default_factory=list)


class InjectionConfig(BaseModel):
    """Configuration for the injection tester."""

    exclude_endpoints: list[str] = Field(default_factory=list)
    max_payloads_per_endpoint: int = 20
    timing_probe_count: int = 3
    timing_threshold_multiplier: float = 3.0
    blind_sql: BlindSQLConfig = Field(default_factory=BlindSQLConfig)
    second_order: SecondOrderConfig = Field(default_factory=SecondOrderConfig)


class AuthConfig(BaseModel):
    """Pre-existing authentication configuration.

    When provided, SecureProbe skips the signup endpoint and uses these
    tokens/cookies directly.  This supports any auth scheme — Bearer tokens,
    cookies, API keys, or custom headers.
    """

    strategy: Literal["bearer", "cookie", "header", "apikey"] = "bearer"
    """Auth delivery mechanism.

    - ``bearer``: Sets ``Authorization: Bearer <token>`` header.
    - ``cookie``: Sets one or more cookies on every request.
    - ``header``: Sets a custom header (specified by ``header_name``).
    - ``apikey``: Sets ``X-API-Key: <token>`` header.
    """

    token_a: str | None = None
    """Pre-existing auth token/value for UserA."""

    token_b: str | None = None
    """Pre-existing auth token/value for UserB.  Optional — when omitted,
    IDOR / privilege-escalation tests that need two accounts are skipped."""

    user_id_a: str | None = None
    """Optional user ID for UserA (used by IDOR tester)."""

    user_id_b: str | None = None
    """Optional user ID for UserB (used by IDOR tester)."""

    header_name: str = "Authorization"
    """Custom header name (only used when ``strategy`` is ``header``)."""

    cookie_name: str | None = None
    """Cookie name (only used when ``strategy`` is ``cookie``)."""

    cookie_domain: str | None = None
    """Optional domain for the cookie jar."""


class RunConfig(BaseModel):
    """Top-level configuration passed to SecureProbeAgent.run()."""

    base_url: str
    routes: list[RouteConfig] = Field(default_factory=list)
    codebase_path: str | None = None
    signup_endpoint: str = "/api/auth/signup"
    delete_endpoint: str | None = None
    """Optional explicit path for deleting a test account (e.g. ``/api/users/me``).
    When set, AccountManager tries this route first before the built-in fallbacks."""
    auth: AuthConfig | None = None
    llm_provider: str = "claude"
    output_format: list[str] = Field(default_factory=lambda: ["markdown", "pdf"])
    output_path: str = "."
    fail_on: Literal["critical", "high", "medium", "low"] | None = None
    llm_call_interval_ms: int = 6000
    """Minimum milliseconds between successive LLM API calls.
    Default 6000ms (6s) fits the worst-case free-tier limit of 10 req/min.
    Paid tiers can lower this (e.g. 1000ms for 60 req/min)."""
    rate_limit: RateLimitConfig | None = None
    idor: IDORConfig | None = None
    injection: InjectionConfig | None = None
    notify: NotifyConfig | None = None
    dom_xss: DOMXSSConfig = Field(default_factory=DOMXSSConfig)
    llm_analysis: LLMAnalysisConfig = Field(default_factory=LLMAnalysisConfig)
    targets: list[dict] = Field(default_factory=list)  # multi-target config; each entry becomes TargetConfig

    @field_validator("base_url")
    @classmethod
    def strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @field_validator("output_format")
    @classmethod
    def validate_formats(cls, v: list[str]) -> list[str]:
        allowed = {"markdown", "pdf", "html"}
        for fmt in v:
            if fmt not in allowed:
                raise ValueError(f"output_format must be one of {allowed}, got {fmt!r}")
        return v


# ── Core dataclasses ──────────────────────────────────────────────────────────

@dataclass
class Endpoint:
    """A single discovered or configured API endpoint."""

    path: str
    method: str
    auth_required: bool = False
    description: str = ""


@dataclass
class OwnerCheckInfo:
    """LLM-inferred owner-check metadata for an endpoint."""

    exists: bool
    quality: str = "unknown"  # "good", "weak", "missing", "unknown"
    description: str | None = None


@dataclass
class EnhancedEndpoint:
    """An endpoint enriched with LLM-extracted intelligence.

    Extends :class:`Endpoint` fields with sensitivity classification,
    data categories, testing recommendations, and attack scenarios.
    Testers use this context to skip irrelevant checks and generate
    smarter payloads.
    """

    # Core fields (same as Endpoint)
    path: str
    method: str
    auth_required: bool = False
    description: str = ""

    # Phase 5a — sensitivity classification
    sensitivity_level: str = "medium"  # low / medium / high / critical
    data_categories: list[str] = field(default_factory=list)
    business_logic: str = ""

    # Phase 5b — parameter intelligence
    owner_check: OwnerCheckInfo | None = None
    dangerous_fields: list[str] = field(default_factory=list)
    injection_candidates: list[str] = field(default_factory=list)
    attack_scenarios: list[str] = field(default_factory=list)
    requires_testing: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def from_endpoint(cls, ep: "Endpoint") -> "EnhancedEndpoint":
        """Create an EnhancedEndpoint from a plain Endpoint with default enrichments."""
        return cls(
            path=ep.path,
            method=ep.method,
            auth_required=ep.auth_required,
            description=ep.description,
        )


@dataclass
class EndpointMap:
    """Collection of endpoints along with their discovery source."""

    endpoints: list[Endpoint]
    source: Literal["codebase", "routes", "combined"]
    parse_warnings: list[str] = field(default_factory=list)


@dataclass
class ReproductionStep:
    """Exact request/response details needed to reproduce a finding."""

    method: str
    url: str
    headers: dict
    body: dict | None
    expected_result: str
    actual_result: str


@dataclass
class Finding:
    """A single security finding produced by a tester module."""

    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    category: str
    affected_endpoint: str
    description: str
    reproduction: ReproductionStep
    recommendation: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))


@dataclass
class TestAccount:
    """Temporary account created during a test run."""

    username: str
    password: str
    token: str | None = None
    user_id: str | None = None


@dataclass
class ReportContent:
    """Structured content sections handed to an exporter."""

    cover: dict
    executive_summary: str
    findings_narrative: list[dict]
    tested_surface: list[dict]
    methodology: str
    appendix: list[dict]


@dataclass
class RunResult:
    """Final result returned by SecureProbeAgent.run()."""

    status: Literal["completed", "failed", "partial"]
    findings: list[Finding]
    report_paths: dict[str, str]
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    error: str | None = None
    threshold_breached: bool = False
    targets: list = field(default_factory=list)           # list[TargetResult]
    notifications_sent: list[str] = field(default_factory=list)
    tester_coverage: list[dict] = field(default_factory=list)
    """Per-tester execution summary: list of dicts with keys
    ``tester``, ``status`` (``"ran"`` | ``"skipped"`` | ``"error"``),
    ``findings`` (int, present when status=``"ran"``), and optionally
    ``reason`` (str, present when status=``"skipped"`` or ``"error"``)."""


@dataclass
class TrackedResource:
    """A resource created during an IDOR test run."""

    resource_id: str
    create_endpoint: str
    read_endpoint: str | None
    update_endpoint: str | None
    delete_endpoint: str | None
    created_by: str  # "user_a" or "user_b"
    deleted: bool = False


@dataclass
class ResourceFamily:
    """A group of related CRUD endpoints sharing a base resource path."""

    base_path: str  # e.g. "/api/posts"
    create: Endpoint | None  # POST /api/posts
    read: Endpoint | None    # GET /api/posts/{id}
    update: Endpoint | None  # PUT/PATCH /api/posts/{id}
    delete: Endpoint | None  # DELETE /api/posts/{id}


@dataclass
class TargetConfig:
    """Configuration for a single scan target in a multi-target run."""
    base_url: str
    label: str = "default"
    signup_endpoint: str = "/api/auth/signup"
    auth: AuthConfig | None = None
    routes: list = field(default_factory=list)
    codebase_path: str | None = None


@dataclass
class TargetResult:
    """Result for a single target in a multi-target run."""
    label: str
    base_url: str
    status: str  # "completed" | "partial" | "failed"
    findings: list  # list[Finding] — avoid circular import by using list
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    risk_rating: str = "info"  # computed via compute_risk_rating()
    error: str | None = None

    def compute_risk_rating(self) -> str:
        """Return the highest severity finding across all findings, or 'info' if none."""
        severity_order = ["critical", "high", "medium", "low", "info"]
        for severity in severity_order:
            if any(getattr(f, "severity", "").lower() == severity for f in self.findings):
                return severity
        return "info"
