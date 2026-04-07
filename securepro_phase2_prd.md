# SecureProbe — Product Requirements Document
## Phase 2

**Version:** 2.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 1 (v1.0) complete and stable

---

## 1. Overview

Phase 2 builds on the Phase 1 foundation without changing the core architecture. It adds three new testing capabilities — rate limiting, a severity threshold flag, and CI/CD integration — and introduces an HTML report format alongside the existing Markdown and PDF outputs.

All four additions are self-contained. None require changes to the orchestrator, the account lifecycle, or the LLM provider interface established in Phase 1.

---

## 2. Goals

- Add rate limiting as a first-class test category
- Give users control over what constitutes a "failed" run via a severity threshold
- Make the agent usable in automated pipelines via CI/CD integration
- Offer an HTML report as a richer, browser-viewable alternative to Markdown and PDF

---

## 3. Non-Goals (Phase 2)

- No IDOR or access control testing — deferred to Phase 3
- No injection testing — deferred to Phase 3
- No changes to the core orchestrator or account manager
- No web UI or hosted dashboard
- No multi-target support (one base URL per run)

---

## 4. What's Changing

### 4.1 Rate Limiting Tester

A new tester module that checks whether sensitive endpoints enforce rate limits. It floods a configurable set of endpoints with rapid requests and checks whether the server responds with `429 Too Many Requests` after a threshold.

Phase 1 already performed a basic rate limit check on the login endpoint inside `AuthTester`. Phase 2 promotes this into a dedicated `RateLimitTester` that covers a broader set of endpoints and is configurable.

### 4.2 Severity Threshold Flag

A new `fail_on` config option. When set, the agent returns a non-zero exit code if any finding meets or exceeds the specified severity. This is a prerequisite for meaningful CI/CD integration.

```python
agent.run({
    ...
    "fail_on": "high"   # exit non-zero if any high or critical finding is found
})
```

Valid values: `"critical"`, `"high"`, `"medium"`, `"low"`. Default is `None` — run always exits zero regardless of findings.

### 4.3 CI/CD Integration

A thin wrapper that makes SecureProbe usable inside GitHub Actions and other CI pipelines. It is not a new testing feature — it is tooling that consumes the `fail_on` flag and the structured `RunResult` to produce pipeline-friendly output.

Delivered as:
- A pre-built GitHub Actions workflow file users can drop into `.github/workflows/`
- A `securepro` CLI entry point (`python -m securepro`) that accepts the same config as `agent.run()` via a YAML config file or CLI flags

### 4.4 HTML Report

A new exporter that produces a single self-contained `.html` file. Findings are colour-coded by severity, the tested surface is presented as a table, and reproduction steps are collapsible. No external dependencies — all styles are inlined so the file renders correctly when shared over email or Slack.

---

## 5. Updated Inputs

```python
agent.run({
    "base_url": "https://yourapp.com",
    "routes": [...],
    "codebase_path": "./src",
    "signup_endpoint": "/api/auth/signup",
    "llm_provider": "claude",
    "output_format": ["markdown", "pdf", "html"],   # html is new
    "output_path": "./reports",
    "fail_on": "high",                               # new — optional
    "rate_limit": {                                  # new — optional
        "endpoints": ["/api/auth/login", "/api/auth/signup", "/api/auth/reset-password"],
        "requests_per_burst": 25,
        "burst_window_ms": 2000,
        "expect_429_after": 10
    }
})
```

---

## 6. Updated Outputs

`RunResult` gains one new field:

```python
@dataclass
class RunResult:
    status: Literal["completed", "failed", "partial"]
    findings: list[Finding]
    report_paths: dict[str, str]     # now includes "html" key if requested
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    error: str | None
    threshold_breached: bool         # new — True if fail_on was set and triggered
```

Exit codes for CLI usage:

| Code | Meaning |
|------|---------|
| 0 | Run completed, no findings at or above threshold |
| 1 | Run completed, threshold breached |
| 2 | Run failed — agent error, not a security finding |

---

## 7. Rate Limiting — Test Scope

Endpoints tested by default if no explicit list is provided:

- Any endpoint containing `login`, `signin`, `signup`, `register`, `reset`, `forgot`, `verify`, or `token` in its path
- Any endpoint that accepts credentials in the request body (detected via static analysis or route description)

Endpoints explicitly excluded from rate limit testing:

- `GET` endpoints with no auth requirement — flooding these is noisy and low value
- Any endpoint the user explicitly excludes via config

---

## 8. CI/CD Integration — GitHub Actions

The pre-built workflow file:

```yaml
# .github/workflows/securepro.yml
name: SecureProbe Security Audit

on:
  push:
    branches: [main, staging]
  schedule:
    - cron: '0 2 * * 1'   # weekly, Monday 2am

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install SecureProbe
        run: pip install securepro

      - name: Run security audit
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          python -m securepro \
            --config securepro.yml \
            --fail-on high

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: securepro-report
          path: ./reports/
```

Users commit a `securepro.yml` config file to their repo alongside the workflow:

```yaml
# securepro.yml
base_url: https://staging.yourapp.com
signup_endpoint: /api/auth/signup
output_format:
  - markdown
  - html
output_path: ./reports
fail_on: high
rate_limit:
  requests_per_burst: 25
  burst_window_ms: 2000
  expect_429_after: 10
```

---

## 9. Success Metrics (Phase 2)

- Rate limit tester correctly identifies an unprotected login endpoint (no 429 returned after 25 requests)
- Rate limit tester produces zero false positives on an endpoint that correctly returns 429 after 10 requests
- `fail_on: high` causes a non-zero exit code when a high severity finding is present
- `fail_on: high` causes a zero exit code when only medium and low findings are present
- HTML report renders correctly in Chrome, Firefox, and Safari without external assets
- GitHub Actions workflow runs end-to-end on a sample app without manual configuration beyond secrets

---

## 10. Phase 3 Candidates

- IDOR / access control testing
- Injection testing — SQL, XSS, command injection
- Multi-target support
- Slack / webhook notification on threshold breach
