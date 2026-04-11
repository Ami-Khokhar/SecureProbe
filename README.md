# SecureProbe — AI-Augmented Security Testing Agent

**Developer-friendly API security scanner for solo devs and small teams**

SecureProbe is an intelligent, AI-augmented security testing agent that audits REST APIs for common vulnerabilities. It automatically discovers endpoints, runs focused security tests, and generates professional reports enriched by Claude AI analysis—all driven by a simple configuration file or Python API.

This agent was made as a Flow for the Gitlab AI Hackathon , this is just recreation of that flow as a standalone system

---

## Features

- **Seven Security Testers**
  - Security Misconfiguration (missing headers, CORS flaws, etc.)
  - Broken Authentication (JWT weaknesses, account enumeration, etc.)
  - Sensitive Data Exposure (PII leakage, stack traces in errors, etc.)
  - Rate Limiting (NEW in Phase 2)
  - IDOR (Insecure Direct Object Reference) testing — auto-detects resource families, cross-user access testing (NEW in Phase 3)
  - Injection testing — SQL injection, reflected/stored XSS, command injection (LLM-assisted, non-destructive) (NEW in Phase 3)
  - Payload safety validator — blocks destructive payloads before dispatch (NEW in Phase 3)

- **Multiple Report Formats**
  - Markdown reports with executive summary, findings, and methodology
  - HTML reports with interactive tables and colour-coded severity (NEW in Phase 2)
  - PDF reports with professional styling via ReportLab

- **CLI with Fail-on Threshold** (NEW in Phase 2)
  - Exit code 1 when High or Critical findings are detected
  - Perfect for CI/CD pipelines and automated security gates

- **CI/CD Integration** (NEW in Phase 2)
  - GitHub Actions workflow template included
  - Easy setup with ANTHROPIC_API_KEY secret

- **Smart Endpoint Discovery**
  - Explicit route manifest support
  - Optional static analysis (Express, FastAPI, Next.js)

- **Non-Destructive Testing**
  - Passive vulnerability detection only
  - Rate-limited requests (200 ms delay, 500 max per run)
  - Automatic cleanup of temporary test accounts

---

## Installation

```bash
pip install securepro
```

---

## Quick Start (Python API)

```python
from securepro import agent

result = agent.run({
    "base_url": "https://api.example.com",
    "routes": [
        {"path": "/api/users",       "method": "GET",  "auth_required": True},
        {"path": "/api/auth/login",  "method": "POST", "auth_required": False},
        {"path": "/api/admin/stats", "method": "GET",  "auth_required": True},
    ],
    "output_format": ["html", "markdown"],
    "output_path": "./reports",
})

print(f"Status: {result.status}")
print(f"Findings: {len(result.findings)}")
for fmt, path in result.report_paths.items():
    print(f"  {fmt}: {path}")
```

---

## CLI Usage

```bash
# Run a scan with securepro.yml config
securepro --config securepro.yml

# Fail the command if any High+ findings are detected (for CI/CD)
securepro --config securepro.yml --fail-on high

# Override output format
securepro --config securepro.yml --output-format markdown,html,pdf

# Specify custom output directory
securepro --config securepro.yml --output-path ./security-reports
```

---

## Configuration File (`securepro.yml`)

SecureProbe is configured via a simple YAML file at your project root:

```yaml
base_url: "https://api.example.com"
routes:
  - path: "/api/users"
    method: GET
    auth_required: true
    description: "Retrieve user list"
  - path: "/api/auth/login"
    method: POST
    auth_required: false
  - path: "/api/admin/stats"
    method: GET
    auth_required: true

codebase_path: "./src"              # Optional: enable static endpoint discovery
signup_endpoint: "/api/auth/signup" # Endpoint for creating test accounts
llm_provider: "claude"              # LLM for report narration
output_format:
  - html
  - markdown
  - pdf
output_path: "./reports"
```

See `securepro.yml.example` in the repository for a complete reference with all optional fields.

---

## Exit Codes (CLI)

| Code | Meaning |
|------|---------|
| 0 | Clean run; no findings at or above the `--fail-on` threshold |
| 1 | Threshold breached (findings at or above the `--fail-on` level detected) |
| 2 | Agent error; scan could not complete due to configuration, network, or API error |

---

## CI/CD Integration

### GitHub Actions Setup

1. **Copy the workflow template:**
   ```bash
   mkdir -p .github/workflows
   cp templates/securepro_github_actions.yml .github/workflows/securepro.yml
   ```

2. **Add your ANTHROPIC_API_KEY secret:**
   - Go to your GitHub repository → Settings → Secrets and variables → Actions
   - Click "New repository secret"
   - Name: `ANTHROPIC_API_KEY`, Value: your Anthropic API key

3. **Add `securepro.yml` to your repository root** (see Configuration File section above)

4. **Push to main or staging** to trigger the first scan

The workflow will:
- Run on every push to `main` or `staging`
- Run weekly on Mondays at 02:00 UTC
- Exit with code 1 if any High or Critical findings are detected
- Upload reports as downloadable artifacts

---

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | Yes | — | API key for the Anthropic Claude API. |
| `SECUREPRO_REQUEST_DELAY_MS` | No | `200` | Minimum milliseconds to wait between HTTP requests. Increase to reduce load on target servers. |
| `SECUREPRO_REQUEST_TIMEOUT_S` | No | `10` | HTTP request timeout in seconds. |
| `SECUREPRO_MAX_RETRIES` | No | `3` | Maximum retry attempts on network errors. |

Set these in your `.env` file or export them as shell variables before running SecureProbe.

---

## Safety & Rate Limiting

SecureProbe is designed to be a **controlled, non-destructive** testing tool:

**What SecureProbe will do:**
- Make standard HTTP/HTTPS requests to the configured `base_url` only
- Create two temporary test accounts via `signup_endpoint` (with `securepro_test_` prefix)
- Probe for common vulnerabilities: missing headers, CORS misconfigurations, JWT flaws, PII leakage, stack traces
- Send at most **500 HTTP requests per run** (hard cap)
- Enforce **minimum 200 ms delay** between requests

**What SecureProbe will NOT do:**
- Follow redirects to external domains
- Persist credentials or sensitive data to disk
- Attempt exploitation (no payload injection, SQL injection, XSS probes, etc.)
- Contact external services (only your API and the Anthropic API)

**Important:** Only run SecureProbe against systems you own or have explicit written permission to test.

---

## Report Sections

Each generated report includes:

1. **Cover Page** — Title, timestamp, target URL, overall status
2. **Executive Summary** — High-level overview of findings by severity
3. **Findings Detail** — Per-vulnerability sections with description, reproduction steps, and remediation
4. **Tested Surface** — Table of all endpoints tested, methods, and authentication requirements
5. **Methodology** — Explanation of security categories and testing approach
6. **Appendix** — CLI parameters, environment configuration, test duration

---

## API Reference

### `securepro.run(config_dict)`

Single public entrypoint. Validates configuration, runs the full security testing pipeline, and returns a `RunResult`.

**Parameters**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `base_url` | `str` | Yes | — | Base URL of the target API |
| `routes` | `list[dict]` | No | `[]` | Explicit endpoint manifest |
| `codebase_path` | `str \| None` | No | `None` | Filesystem path for static analysis |
| `signup_endpoint` | `str` | No | `"/api/auth/signup"` | Endpoint for creating test accounts |
| `llm_provider` | `str` | No | `"claude"` | LLM backend (only `"claude"` supported) |
| `output_format` | `list[str]` | No | `["markdown", "pdf"]` | Report formats: `"html"`, `"markdown"`, `"pdf"` |
| `output_path` | `str` | No | `"."` | Output directory for reports |

**Returns:** `RunResult` with fields:
- `status`: `"completed"`, `"failed"`, or `"partial"`
- `findings`: `list[Finding]` sorted by severity
- `report_paths`: `dict[str, str]` mapping format to file path
- `tested_endpoints`: `list[str]` of tested routes
- `accounts_cleaned_up`: `bool` indicating test account cleanup success
- `duration_seconds`: `float` of total run time
- `error`: `str | None` error message if run failed

---

## Phase 3: IDOR & Injection Testing

### IDOR Testing

SecureProbe automatically detects resource families (groups of CRUD endpoints sharing
a base path) and tests for insecure direct object references by:

1. Creating a resource as UserA
2. Attempting to read, update, and delete it as UserB
3. Flagging any successful cross-user access

**Severity:**

| Scenario | Severity |
|----------|----------|
| UserB reads UserA's resource (200) | High |
| UserB updates UserA's resource (200) | Critical |
| UserB deletes UserA's resource (200) | Critical |

**Config (`securepro.yml`):**

```yaml
idor:
  auto_detect: true          # auto-detect resource families
  resources: []              # explicit base paths to test (e.g. ["/api/posts"])
```

### Injection Testing

Tests each input-bearing endpoint (POST/PUT/PATCH, and GET with parameters) for:

- **SQL Injection** — DB error fingerprinting (MySQL, PostgreSQL, SQLite, Oracle, MSSQL)
- **Reflected XSS** — payload reflection detection with HTML encoding checks
- **Stored XSS** — write inert marker, read back as different user
- **Command Injection** — timing-based probes only (`sleep`/`ping`)

Uses the Claude LLM to generate contextually relevant, **non-destructive** payloads.
All payloads are validated through a safety blocklist before dispatch.

**Config (`securepro.yml`):**

```yaml
injection:
  exclude_endpoints: []          # paths to skip
  max_payloads_per_endpoint: 20
  timing_probe_count: 3
  timing_threshold_multiplier: 3.0
```

### Payload Safety

SecureProbe never sends destructive payloads. The built-in `PayloadValidator` blocks:
- Destructive SQL (`DROP TABLE`, `DELETE FROM`, `TRUNCATE`, `UPDATE ... SET`)
- System file reads (`/etc/passwd`, `C:\Windows`)
- Outbound network requests (`curl`, `wget`, external URLs)
- Executable XSS (`<script>`, `javascript:`)
- Shell destructives (`rm -rf`, `rmdir`, `mkfs`)

If >30% of LLM-generated payloads for an endpoint are blocked, that endpoint is
skipped and an error is logged.

---

## Phase 4: Advanced Scanning & Multi-Target

### Multi-Target Scanning

Scan multiple APIs in a single run and get a combined report:

```yaml
# securepro.yml
targets:
  - label: "production"
    base_url: "https://api.example.com"
    signup_endpoint: "/api/auth/signup"
  - label: "staging"
    base_url: "https://staging.api.example.com"

fail_on: high
output_format: [markdown, html]
```

Backwards compatible: configs using `base_url` at the top level continue to work as a single-target scan.

### Boolean Blind SQL Injection

Automatically runs after InjectionTester on endpoints with no SQL error output. Uses boolean probe pairs to detect behavioural differences:

- `' AND '1'='1` (true) vs `' AND '1'='2` (false)
- Requires ≥3 of 4 probe pairs to confirm before raising a finding (High)

Enable/configure in `securepro.yml`:
```yaml
injection:
  blind_sql:
    enabled: true
    probe_count: 5
```

### Second-Order Injection

Writes a payload into a resource (via POST), then triggers read endpoints to detect stored/delayed execution:
- SQL errors in trigger response → Critical
- XSS/command signals in trigger response → High
- Cleanup: created resources are always deleted

```yaml
injection:
  second_order:
    enabled: true
```

### DOM-Based XSS

Uses a headless browser (Playwright) to detect XSS that only fires in the DOM:
- JS execution confirmed → High
- HTML injection without JS execution → Medium

**Setup:**
```bash
pip install securepro[dom]
playwright install chromium
```

**Config:**
```yaml
dom_xss:
  enabled: true
  browser: chromium   # chromium | firefox | webkit
  timeout_ms: 5000
```

### Notifications

Send results to Slack or a custom webhook after each run:

```yaml
notify:
  slack:
    webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
    on: [threshold_breached, failed]
  webhook:
    url: "https://your-server.com/securepro-results"
    on: [threshold_breached, failed]
```

**Trigger events:** `completed` | `threshold_breached` | `failed`

### Updated Tester Pipeline (Phase 4)

```
MisconfigTester → AuthTester → DataExposureTester → RateLimitTester
→ IDORTester → InjectionTester → BlindSQLTester → SecondOrderTester
→ DOMXSSTester (optional)
```

---

## Running Tests

```bash
# Install development dependencies
pip install -e ".[dev]"

# Run the full test suite
pytest

# Run with verbose output
pytest -v

# Run a specific test file
pytest tests/test_misconfig.py -v
```

Tests use `pytest-httpx` to mock HTTP responses without hitting real servers. Coverage includes `MisconfigTester`, `AuthTester`, `DataExposureTester`, and `RateLimitTester`.

---

## License

MIT
