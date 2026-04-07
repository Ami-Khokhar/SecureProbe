# SecureProbe — Product Requirements Document
## Phase 4

**Version:** 4.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 3 (v3.0) complete and stable

---

## 1. Overview

Phase 4 completes the core SecureProbe feature set. It extends the injection testing introduced in Phase 3 with two advanced detection strategies — boolean-based blind SQL injection and second-order injection — adds DOM-based XSS detection via a headless browser, introduces multi-target support for running audits across multiple environments in a single invocation, and adds Slack and webhook notifications so teams can receive findings without manually checking report files.

---

## 2. Goals

- Detect SQL injection vulnerabilities that produce no visible error output via boolean-based blind detection
- Detect second-order injection where a payload is stored and triggered in a different request context
- Detect DOM-based XSS vulnerabilities that only manifest when JavaScript executes in a real browser
- Allow a single SecureProbe run to audit multiple targets and produce a unified report
- Notify teams via Slack or a generic webhook when a run completes or a threshold is breached

---

## 3. Non-Goals (Phase 4)

- No time-based blind SQL injection as a primary strategy — it remains a corroborating signal only
- No authenticated browser sessions for DOM XSS (browser tests run unauthenticated in Phase 4)
- No support for non-REST targets (GraphQL, gRPC, WebSocket)
- No persistent scheduling — runs are still triggered manually or via CI/CD
- No remediation verification (re-testing after a fix is applied)

---

## 4. What's New

### 4.1 Boolean-Based Blind SQL Injection

Extends `InjectionTester` with a new detection strategy for endpoints that are vulnerable to SQL injection but return no error messages — the server silently swallows the database error and returns a generic response.

The strategy sends pairs of boolean payloads — one that evaluates to true, one that evaluates to false — and compares the responses. A consistent, reproducible difference in response content or length between the true and false conditions is the signal.

This is more reliable than timing alone and does not require the server to leak any error text.

### 4.2 Second-Order Injection

Extends the stored XSS two-step probe pattern from Phase 3 into a generalised second-order injection framework. A payload is written via one endpoint and the agent then triggers a different endpoint that is expected to process the stored value. If the processing endpoint produces a content or timing signal, a finding is raised.

This covers cases where, for example, a username containing a SQL injection payload is stored at signup and later executed when an admin views a user list.

### 4.3 DOM-Based XSS via Headless Browser

Introduces a headless browser (Playwright) as an optional dependency. When enabled, `DOMXSSTester` navigates to each testable URL with an injected payload in the query string or fragment and listens for JavaScript execution signals — `alert()`, `console.error()`, or DOM mutations caused by injected markup.

This is a separate tester module, not an extension of `InjectionTester`, because it operates at the browser level rather than the HTTP level.

### 4.4 Multi-Target Support

Allows a single `agent.run()` call or CLI invocation to test multiple base URLs. Each target runs through the full tester pipeline independently. Results are aggregated into a single unified report with per-target sections, and a combined risk summary across all targets.

### 4.5 Slack and Webhook Notifications

A new `Notifier` module that fires after every run. Supports two delivery methods:

- **Slack** — posts a summary message to a configured channel via Incoming Webhooks. Includes overall risk rating, finding counts by severity, and a link to the report if an artifact URL is provided.
- **Generic webhook** — sends a `POST` request with the full `RunResult` serialised as JSON to any URL. Useful for integrating with PagerDuty, custom dashboards, or internal tooling.

Both are optional and configured independently. Either, both, or neither can be active per run.

---

## 5. Updated Inputs

```python
agent.run({
    "targets": [                                  # replaces "base_url" — supports multiple
        {
            "base_url": "https://staging.yourapp.com",
            "label": "staging",                   # optional — used in report headings
            "signup_endpoint": "/api/auth/signup",
            "routes": [...],
            "codebase_path": "./src",
        },
        {
            "base_url": "https://dev.yourapp.com",
            "label": "dev",
            "signup_endpoint": "/api/auth/signup",
        }
    ],
    "llm_provider": "claude",
    "output_format": ["markdown", "pdf", "html"],
    "output_path": "./reports",
    "fail_on": "high",
    "rate_limit": { ... },
    "idor": { ... },
    "injection": {
        "exclude_endpoints": [],
        "max_payloads_per_endpoint": 20,
        "timing_probe_count": 3,
        "timing_threshold_multiplier": 3.0,
        "blind_sql": {                            # new
            "enabled": True,
            "probe_count": 5                      # true/false pairs per endpoint
        },
        "second_order": {                         # new
            "enabled": True,
            "write_read_pairs": []                # optional — omit for auto-detect
        }
    },
    "dom_xss": {                                  # new — optional
        "enabled": False,                         # default: False (requires Playwright)
        "browser": "chromium",                    # chromium | firefox | webkit
        "timeout_ms": 5000
    },
    "notify": {                                   # new — optional
        "slack": {
            "webhook_url": "https://hooks.slack.com/services/...",
            "on": ["completed", "threshold_breached"]   # when to notify
        },
        "webhook": {
            "url": "https://your-internal-tool.com/securepro",
            "on": ["completed"]
        }
    }
})
```

Single-target backwards compatibility is preserved — `base_url` at the top level is still accepted and treated as a single-element `targets` list.

---

## 6. Updated Outputs

`RunResult` is extended for multi-target support:

```python
@dataclass
class RunResult:
    status: Literal["completed", "failed", "partial"]
    targets: list[TargetResult]          # one per target — replaces flat findings list
    findings: list[Finding]              # flattened across all targets — kept for backwards compat
    report_paths: dict[str, str]
    accounts_cleaned_up: bool
    duration_seconds: float
    error: str | None
    threshold_breached: bool
    notifications_sent: list[str]        # new — ["slack", "webhook"] if fired

@dataclass
class TargetResult:
    label: str
    base_url: str
    findings: list[Finding]
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    risk_rating: Literal["critical", "high", "medium", "low", "none"]
```

---

## 7. Boolean-Based Blind SQL Injection — Scope

Tested on the same input-bearing endpoints as the existing SQL injection tests. Activated when the standard error-based detection produces no content signal — meaning the endpoint may be suppressing errors.

Boolean payload pairs used:

| True condition | False condition |
|---------------|----------------|
| `' AND '1'='1` | `' AND '1'='2` |
| `1 AND 1=1` | `1 AND 1=2` |
| `' OR 'x'='x` | `' OR 'x'='y` |

A finding is raised when the true condition response consistently differs from the false condition response across all `probe_count` pairs, AND the clean baseline matches the true condition (confirming the app is reflecting the boolean result rather than returning static content).

Severity: **High** — blind SQL injection is exploitable even without error output.

---

## 8. Second-Order Injection — Scope

Auto-detection identifies write-read pairs using the same resource family grouping from `IDORTester`. For each resource family where the write endpoint accepts a string field that could plausibly be used in a downstream query or template (field names: `name`, `username`, `title`, `description`, `bio`, `comment`, `query`, `search`), the agent:

1. Writes a payload to the field via the create endpoint
2. Triggers the read endpoint for the same resource
3. Triggers any other endpoint in the family that processes the stored value (e.g. a search endpoint that queries across stored names)
4. Evaluates each triggered response for content and timing signals

Severity follows the same rules as direct injection — Critical for SQL, High for XSS and command injection.

---

## 9. DOM-Based XSS — Scope

Tested on `GET` endpoints where query parameters or URL fragments are reflected into the page. The headless browser navigates to the URL with a probe payload and listens for:

- `window.alert()` being called
- `window.onerror` firing with an injected message
- The probe marker appearing in the DOM in an unescaped, executable context

DOM XSS is opt-in (`dom_xss.enabled: False` by default) because it requires Playwright to be installed separately and adds significant run time.

Severity: **High** — DOM XSS is client-side exploitable regardless of server-side encoding.

---

## 10. Multi-Target — Behaviour

- Each target runs sequentially, not in parallel — parallel runs risk overwhelming smaller staging servers and make timing-based signals unreliable
- Each target gets its own test accounts, created and cleaned up independently
- If one target fails entirely (e.g. unreachable), the run continues with remaining targets and the failed target is marked as `status: failed` in its `TargetResult`
- The unified report has a summary section across all targets followed by per-target finding sections
- `fail_on` threshold is evaluated across all targets combined — if any target has a finding at or above threshold, `threshold_breached` is `True`

---

## 11. Notifications — Behaviour

Notifications fire once per run, after the report is written, regardless of whether findings were found. The `on` config controls which run outcomes trigger a notification:

| Value | Triggers when |
|-------|--------------|
| `completed` | Every completed run |
| `threshold_breached` | `RunResult.threshold_breached` is `True` |
| `failed` | `RunResult.status` is `"failed"` |

Slack message format:

```
SecureProbe run complete — staging
Risk: HIGH  |  3 findings (1 critical, 2 high)
Target: https://staging.yourapp.com
Duration: 7m 42s
```

Notification failures (Slack unreachable, webhook returns non-2xx) are logged as warnings and noted in `RunResult.notifications_sent` as absent — they never cause the run to fail.

---

## 12. Success Metrics (Phase 4)

- Boolean blind SQL injection correctly identifies a vulnerable endpoint that suppresses error output
- Boolean blind SQL injection produces zero false positives on a parameterised endpoint
- Second-order injection correctly detects a stored payload triggered by a downstream endpoint
- DOM XSS tester detects an `alert()` execution on a known-vulnerable test page
- Multi-target run correctly aggregates findings from two targets into a single report
- Multi-target run continues when one target is unreachable
- Slack notification is sent within 5 seconds of run completion
- Webhook delivers the full `RunResult` JSON payload correctly
- Single-target runs using the legacy `base_url` config key continue to work without modification

---

## 13. Future Candidates (Phase 5+)

- Time-based blind SQL injection as a primary (not corroborating) strategy
- Authenticated DOM XSS browser sessions
- GraphQL support
- Remediation verification — re-test specific findings after a fix
- Persistent scheduling without CI/CD dependency
- Web UI / hosted dashboard
