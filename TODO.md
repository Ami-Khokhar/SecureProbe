# SecureProbe — Implementation To-Do List

> Derived from the **PRD v1.0** and **Technical Specification v1.0** (March 2026)

---

## Phase 1: Project Setup & Foundation

- [ ] Initialize the Python project with the directory structure defined in the tech spec
- [ ] Create `pyproject.toml` with all dependencies (`httpx`, `anthropic`, `python-jose`, `pydantic`, `reportlab`, `python-dotenv`, `rich`)
- [ ] Set up `.env.example` with `ANTHROPIC_API_KEY`, `SECUREPRO_REQUEST_DELAY_MS`, `SECUREPRO_REQUEST_TIMEOUT_S`, `SECUREPRO_MAX_RETRIES`
- [ ] Create all `__init__.py` files for packages: `securepro/`, `testers/`, `llm/`, `accounts/`, `exporters/`
- [ ] Write the `README.md` with project overview, installation, and usage instructions

---

## Phase 2: Core Data Models & Configuration

- [ ] Define `RunConfig` Pydantic model for input validation (`base_url`, `routes`, `codebase_path`, `signup_endpoint`, `llm_provider`, `output_format`, `output_path`)
- [ ] Define `Endpoint` dataclass (path, method, auth_required, description)
- [ ] Define `EndpointMap` dataclass (endpoints, source, parse_warnings)
- [ ] Define `Finding` dataclass (id, title, severity, category, affected_endpoint, description, reproduction, recommendation)
- [ ] Define `ReproductionStep` dataclass (method, url, headers, body, expected_result, actual_result)
- [ ] Define `RunResult` dataclass (status, findings, report_paths, tested_endpoints, accounts_cleaned_up, duration_seconds, error)
- [ ] Define `ReportContent` dataclass for LLM-synthesized report output
- [ ] Define `TestAccount` dataclass for account credentials

---

## Phase 3: Static Analyzer — `static_analyzer.py`

- [ ] Implement route manifest parser (accept list of route dicts, normalize into `EndpointMap`)
- [ ] Implement best-effort codebase parser for **Express** route patterns
- [ ] Implement best-effort codebase parser for **FastAPI** route patterns
- [ ] Implement best-effort codebase parser for **Next.js API routes** (file-system based)
- [ ] Implement `combined` mode — merge codebase-discovered routes with provided manifest, deduplicate
- [ ] Log warnings for routes that cannot be parsed confidently

---

## Phase 4: Account Manager — `accounts/account_manager.py`

- [ ] Implement `create_accounts()` — call `signup_endpoint` to create UserA and UserB with random `securepro_test_`-prefixed credentials
- [ ] Store credentials **in memory only** — never log or persist beyond the run
- [ ] Implement `cleanup()` — delete both test accounts on success or error
- [ ] Register a cleanup handler (e.g., `atexit` or try/finally) to ensure cleanup runs even on crash
- [ ] Return clear error if account creation fails, so auth/data tests can be skipped

---

## Phase 5: Base Tester — `testers/base_tester.py`

- [ ] Implement `BaseTester` abstract base class
- [ ] Implement `_request()` wrapper using `httpx.Client` with:
  - Configurable timeout (default 10s)
  - Minimum 200ms delay between requests (configurable via env)
  - Automatic retry on network errors (max retries from env)
  - Request/response logging
  - Error handling that doesn't crash the run
- [ ] Cap maximum requests per run at **500** to prevent accidental DoS
- [ ] Define abstract `run(endpoints) -> list[Finding]` method

---

## Phase 6: Security Misconfiguration Tester — `testers/misconfig_tester.py`

- [ ] Send `HEAD` / `OPTIONS` requests to all endpoints to inspect response headers
- [ ] Check for missing/misconfigured security headers:
  - `Content-Security-Policy`
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Strict-Transport-Security`
  - `Referrer-Policy`
- [ ] CORS probe — send request with `Origin: https://evil.com`, check if `Access-Control-Allow-Origin` reflects it or is `*`
- [ ] Error verbosity check — send intentionally malformed request, inspect response for stack traces, file paths, framework identifiers
- [ ] HTTP→HTTPS redirect check — call `http://` version of base_url, expect 301/302
- [ ] Debug mode indicator check in responses

---

## Phase 7: Authentication Tester — `testers/auth_tester.py`

- [ ] Call each `auth_required: true` endpoint with **no token** → expect 401/403
- [ ] Call each `auth_required: true` endpoint with an **expired token** → expect 401
- [ ] Call each `auth_required: true` endpoint with a **JWT where `alg` is set to `none`** → expect rejection
- [ ] Call each `auth_required: true` endpoint with a **tampered JWT** (modified payload, invalid signature) → expect rejection
- [ ] Test for **weak signing algorithms** (`HS256` with empty secret)
- [ ] Check JWT for missing `exp` claim
- [ ] Rate-limiting test — call login endpoint **20 times** in rapid succession → check for 429 response
- [ ] JWT manipulation via base64 decode/modify/re-encode (no external JWT library needed for manipulation)

---

## Phase 8: Data Exposure Tester — `testers/data_exposure_tester.py`

- [ ] Call each endpoint as UserA, inspect response fields for **PII patterns** (emails, phone numbers, national IDs, full names combined with other PII)
- [ ] Trigger **404 errors** intentionally, inspect responses for internal path disclosure
- [ ] Trigger **500 errors** intentionally, inspect responses for stack traces, internal paths, server details
- [ ] Check response headers for server info leakage: `Server`, `X-Powered-By`, `X-AspNet-Version`
- [ ] Detect overly broad response payloads (mass assignment exposure)

---

## Phase 9: LLM Provider — `llm/`

- [ ] Implement `BaseLLMProvider` abstract class with:
  - `generate_payloads(endpoint, test_type) -> list[str]`
  - `synthesise_report(findings, tested_endpoints) -> ReportContent`
- [ ] Implement `ClaudeProvider` using `claude-sonnet-4-20250514` via the `anthropic` SDK
  - Payload generation — contextually relevant payloads based on endpoint path, method, and parameters
  - Report synthesis — human-readable findings with remediation advice
- [ ] Implement **template-based fallback** for report generation when LLM API fails
- [ ] Support provider swapping via `llm_provider` config parameter

---

## Phase 10: Report Writer — `llm/report_writer.py`

- [ ] Pass raw findings + tested endpoints to LLM for synthesis
- [ ] Generate the 6-section report structure:
  1. Cover (agent name, target URL, date, overall risk rating)
  2. Executive Summary (findings count by severity, key risks)
  3. Findings (ordered by severity, one section per finding with reproduction steps)
  4. Tested Surface (table of endpoints with checks applied)
  5. Methodology (what was/wasn't tested)
  6. Appendix (raw reproduction steps)
- [ ] Fall back to template-based report if LLM API errors out

---

## Phase 11: Report Exporters — `exporters/`

- [ ] Implement `MarkdownExporter` — write structured report to `.md` file
- [ ] Implement `PdfExporter` — generate PDF using `reportlab` with proper formatting
- [ ] Support configurable `output_path` (default: current directory)
- [ ] Support `output_format` toggle (markdown only, pdf only, or both)

---

## Phase 12: Result Collector — `result_collector.py`

- [ ] Aggregate findings from all testers
- [ ] Deduplicate findings (same endpoint + same vulnerability = one entry)
- [ ] Assign UUIDs to each finding
- [ ] Sort findings by severity (Critical → Info)

---

## Phase 13: Orchestrator — `orchestrator.py`

- [ ] Accept `RunConfig` and drive the full pipeline:
  1. Run `StaticAnalyzer` to build `EndpointMap`
  2. Run `AccountManager.create_accounts()` (handle failure gracefully)
  3. Run testers in sequence: `MisconfigTester` → `AuthTester` → `DataExposureTester`
  4. Collect results via `ResultCollector`
  5. Generate report via `LLMReportWriter`
  6. Export via `MarkdownExporter` / `PdfExporter`
  7. Cleanup test accounts
- [ ] Catch unhandled exceptions per tester — mark category as errored, continue
- [ ] Log all steps via `rich` for terminal output
- [ ] Track run duration

---

## Phase 14: Public API — `agent.py`

- [ ] Implement `agent.run(config_dict) -> RunResult` as the single public entrypoint
- [ ] Validate input config via Pydantic
- [ ] Load env vars from `.env` via `python-dotenv`
- [ ] Instantiate the correct `LLMProvider` based on config
- [ ] Delegate to `Orchestrator`
- [ ] Return `RunResult`

---

## Phase 15: Error Handling (Cross-Cutting)

- [ ] Network error on single request → log warning, skip check, continue
- [ ] Test account creation failure → skip auth + data exposure tests, note in report
- [ ] LLM API error → fall back to template-based report, flag in output
- [ ] Account cleanup failure → flag prominently in report, log details
- [ ] Unhandled exception in tester → catch at orchestrator, mark category errored, continue
- [ ] Never follow redirects to different domains

---

## Phase 16: Testing

- [ ] Write `tests/test_misconfig.py` — unit tests for misconfiguration checks
- [ ] Write `tests/test_auth.py` — unit tests for authentication tests
- [ ] Write `tests/test_data_exposure.py` — unit tests for data exposure tests
- [ ] Integration test against a deliberately misconfigured test server:
  - Detects misconfigured CORS
  - Flags missing security headers
  - Identifies unprotected endpoint returning 200 without auth
  - Identifies JWT with `alg:none` accepted
- [ ] Verify report generation completes in **< 3 minutes** for 30 routes
- [ ] Verify **zero false positives** on a correctly configured reference app

---

## Phase 17: Polish & Documentation

- [ ] Finalize `README.md` with full API reference, examples, and config options
- [ ] Add inline docstrings to all public methods
- [ ] Add type hints throughout
- [ ] Review all TODOs and remove or convert to GitHub issues

---

# ═══════════════════════════════════════════════════════════════
# PHASE 2 — Rate Limiting · Severity Threshold · CI/CD · HTML Report
# ═══════════════════════════════════════════════════════════════

> Derived from **Phase 2 PRD v2.0** and **Phase 2 Technical Specification v2.0** (March 2026)
> **Depends On:** Phase 1 (v1.0) complete and stable

---

## Phase 2.1: Rate Limit Tester — `testers/rate_limit_tester.py` [NEW]

### Data model
- [ ] Define `RateLimitConfig` dataclass (`endpoints`, `requests_per_burst`, `burst_window_ms`, `expect_429_after`)
- [ ] Add `rate_limit` optional field to `RunConfig` Pydantic model

### Auto-detection logic
- [ ] Implement `_should_test()` — match endpoint paths against keyword list (`login`, `signin`, `signup`, `register`, `reset`, `forgot`, `verify`, `token`, `refresh`)
- [ ] Exclude unauthenticated `GET` endpoints from auto-detection
- [ ] Implement `_resolve_targets()` — use explicit endpoint list from config, fall back to auto-detected targets

### Burst execution
- [ ] Implement `_test_endpoint()` — fire `requests_per_burst` requests in rapid succession and record `(request_number, status_code)` tuples
- [ ] Detect first `429` response in the sequence
- [ ] Return `None` (pass) if `429` arrives at or before `expect_429_after` threshold
- [ ] Return `no_429` finding (severity **High**) if no `429` received at all
- [ ] Return `late_429` finding (severity **Medium**) if `429` arrives after `expect_429_after`

### Request construction
- [ ] Implement `PLACEHOLDER_BODIES` map for auth endpoint types (`login`, `signup`, `reset`, `verify`, `default`)
- [ ] Auto-select placeholder body based on endpoint path keywords
- [ ] Ensure tester does **not** attempt real authentication — goal is triggering rate limiter only

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` method conforming to `BaseTester` interface
- [ ] Handle network errors per endpoint — log warning, skip, continue

---

## Phase 2.2: Severity Threshold Flag — `result_collector.py` [MODIFY]

- [ ] Define `SEVERITY_ORDER` constant: `["info", "low", "medium", "high", "critical"]`
- [ ] Implement `evaluate_threshold(findings, fail_on)` method on `ResultCollector`
  - Return `False` when `fail_on` is `None`
  - Return `True` when any finding severity ≥ `fail_on` level
  - Return `False` when all findings are below `fail_on` level
- [ ] Add `threshold_breached: bool` field to `RunResult` dataclass
- [ ] Add `fail_on` optional field to `RunConfig` (valid values: `critical`, `high`, `medium`, `low`, `None`)

### Integration with `agent.py` [MODIFY]
- [ ] Pass `fail_on` from config into `ResultCollector.evaluate_threshold()`
- [ ] Set `RunResult.threshold_breached` from `evaluate_threshold()` return value
- [ ] Ensure `agent.run()` always returns normally — never raises on threshold breach

---

## Phase 2.3: CLI Entry Point — `cli.py` [NEW]

### CLI setup
- [ ] Register CLI entry point in `pyproject.toml`: `securepro = "securepro.cli:main"`
- [ ] Support `python -m securepro` invocation via `__main__.py`
- [ ] Use `click` library for argument parsing

### CLI flags
- [ ] `--config PATH` — path to `securepro.yml` (required)
- [ ] `--base-url TEXT` — override `base_url` from config
- [ ] `--fail-on TEXT` — override `fail_on` from config (`critical|high|medium|low`)
- [ ] `--output-path PATH` — override `output_path` from config
- [ ] `--output-format TEXT` — comma-separated list (`markdown,pdf,html`)
- [ ] `--quiet` — suppress all output except exit code
- [ ] `--help` — show usage

### Exit code handling
- [ ] Exit `0` — run completed, no findings at or above threshold
- [ ] Exit `1` — run completed, threshold breached
- [ ] Exit `2` — run failed (agent error, not a security finding)

---

## Phase 2.4: Config Loader — `config_loader.py` [NEW]

- [ ] Implement `ConfigLoader.load(path, overrides) -> RunConfig`
- [ ] Parse YAML config file using `pyyaml`
- [ ] Merge CLI overrides (non-`None` values) on top of YAML values
- [ ] Validate merged config via Pydantic `RunConfig` model
- [ ] On file not found → exit code `2` with clear error message
- [ ] On invalid schema → print Pydantic `ValidationError`, exit code `2`

### Config file schema (`securepro.yml`)
- [ ] Support all fields: `base_url`, `signup_endpoint`, `codebase_path`, `routes`, `llm_provider`, `output_format`, `output_path`, `fail_on`, `rate_limit`
- [ ] Create `securepro.yml.example` reference file in project root

---

## Phase 2.5: HTML Report Exporter — `exporters/html_exporter.py` [NEW]

### Design constraints
- [ ] Output a single self-contained `.html` file — no external CSS, JS, or font references
- [ ] All styles inlined in a `<style>` block in `<head>`
- [ ] Must render correctly at 800px–1600px viewport widths

### Severity colour map
- [ ] Critical → background `#fdf0ee`, border `#c0392b`, text `#922b21`
- [ ] High → background `#fef6ec`, border `#e67e22`, text `#a04000`
- [ ] Medium → background `#eaf4fb`, border `#2980b9`, text `#1a5276`
- [ ] Low → background `#eafaf1`, border `#27ae60`, text `#1e8449`
- [ ] Info → background `#f4f6f6`, border `#95a5a6`, text `#566573`

### Report sections
- [ ] `<header>` — target URL, date, overall risk rating
- [ ] `<section id="summary">` — findings count by severity
- [ ] `<section id="findings">` — one card per finding (severity badge, title, endpoint, description, collapsible reproduction steps, recommendation)
- [ ] `<section id="surface">` — tested endpoints table
- [ ] `<section id="methodology">` — what was/wasn't tested
- [ ] `<footer>`

### Finding cards
- [ ] Render findings as `<div class="finding severity-{level}">` cards
- [ ] Severity badge with colour coding
- [ ] Reproduction steps in `<details>` / `<summary>` collapsible block
- [ ] Recommendation section per finding

### Integration
- [ ] Add `"html"` as valid option in `output_format` config
- [ ] Add `"html"` key to `RunResult.report_paths` dict when HTML is requested
- [ ] Handle HTML write failure gracefully — log warning, skip HTML, other formats still written

---

## Phase 2.6: Orchestrator Updates — `orchestrator.py` [MODIFY]

- [ ] Add `RateLimitTester` to `TESTERS` list: `[MisconfigTester, AuthTester, DataExposureTester, RateLimitTester]`
- [ ] `RateLimitTester` runs last (no dependency on other testers' results)
- [ ] Add `HtmlExporter` to the export pipeline when `"html"` is in `output_format`

---

## Phase 2.7: Dependencies & Project Config — `pyproject.toml` [MODIFY]

- [ ] Add `pyyaml>=6.0` dependency (YAML config parsing)
- [ ] Add `click>=8.1` dependency (CLI argument handling)
- [ ] Add `[project.scripts]` entry: `securepro = "securepro.cli:main"`

---

## Phase 2.8: CI/CD Integration — GitHub Actions [NEW]

- [ ] Create `templates/securepro_github_actions.yml` — pre-built workflow template
  - Triggers on push to `main`/`staging` and weekly schedule (`0 2 * * 1`)
  - Sets up Python 3.11
  - Installs SecureProbe via pip
  - Runs `python -m securepro --config securepro.yml --fail-on high`
  - Uploads `./reports/` as artifact (runs on `always()`)
- [ ] Document usage: users copy workflow to `.github/workflows/` and add `ANTHROPIC_API_KEY` secret

---

## Phase 2.9: Error Handling (Phase 2 Scenarios)

- [ ] Rate limit test network error → log warning, skip that endpoint, continue
- [ ] All rate limit targets unreachable → mark `RateLimitTester` as errored, note in report
- [ ] YAML config file not found → exit code `2` with clear error message (before any requests)
- [ ] YAML config invalid schema → Pydantic `ValidationError` printed, exit code `2`
- [ ] HTML export write failure → log warning, skip HTML, continue with other formats

---

## Phase 2.10: Testing

### Rate limit tests — `tests/test_rate_limit.py` [NEW]
- [ ] Auto-detection selects correct endpoints from a sample route list
- [ ] Auto-detection correctly excludes unauthenticated `GET` endpoints
- [ ] `_test_endpoint` returns `None` when 429 arrives before threshold
- [ ] `_test_endpoint` returns a `no_429` finding when no 429 is received
- [ ] `_test_endpoint` returns a `late_429` finding when 429 arrives after threshold

### Threshold tests
- [ ] `evaluate_threshold` returns `False` when `fail_on` is `None`
- [ ] `evaluate_threshold` returns `True` when a finding meets the threshold
- [ ] `evaluate_threshold` returns `False` when all findings are below the threshold

### CLI tests
- [ ] CLI exits with code `0` on clean run
- [ ] CLI exits with code `1` on threshold breach
- [ ] CLI exits with code `2` on agent error

### HTML exporter tests — `tests/test_exporters.py` [NEW]
- [ ] Output is valid HTML (no unclosed tags)
- [ ] All finding severities render the correct CSS class
- [ ] File is self-contained — no external resource references
- [ ] Reproduction steps are wrapped in `<details>` blocks

---

## Phase 2.11: Documentation & Polish

- [ ] Update `README.md` with Phase 2 features: rate limiting, `fail_on`, CLI usage, HTML reports, CI/CD setup
- [ ] Add docstrings to all new public methods
- [ ] Add type hints to all new modules
- [ ] Create `securepro.yml.example` with annotated config reference
