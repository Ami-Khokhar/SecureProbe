# SecureProbe — Phase 4 Implementation To-Do List

> Derived from **Phase 4 PRD v4.0** and **Phase 4 Technical Specification v4.0** (March 2026)
> **Depends On:** Phase 3 (v3.0) complete and stable

---

## 4.1: Multi-Target Architecture

### Data models — `models/target_result.py` [NEW]
- [ ] Define `TargetConfig` dataclass (`base_url`, `label`, `signup_endpoint`, `routes`, `codebase_path`)
- [ ] Define `TargetResult` dataclass (`label`, `base_url`, `status`, `findings`, `tested_endpoints`, `accounts_cleaned_up`, `duration_seconds`, `risk_rating`, `error`)
- [ ] Implement `compute_risk_rating()` — highest severity finding across all findings for the target

### Models refactor — `models/` [NEW]
- [ ] Create `models/__init__.py`
- [ ] Move `Finding` to `models/finding.py`
- [ ] Move `RunResult` to `models/run_result.py` and extend with:
  - `targets: list[TargetResult]` — one per target
  - `findings: list[Finding]` — flattened across all targets (backwards compat)
  - `notifications_sent: list[str]` — `["slack", "webhook"]` if fired

### Config normalisation — `config_loader.py` [MODIFY]
- [ ] Support `targets` array in YAML config (each entry: `base_url`, `label`, `signup_endpoint`, `routes`, `codebase_path`)
- [ ] Backwards compatibility — if `base_url` exists at top level without `targets`, promote to single-element `targets` list with `label: "default"`
- [ ] Validate each target entry via Pydantic

### Agent multi-target loop — `agent.py` [MODIFY]
- [ ] Iterate over `config.targets`, call `_run_single_target()` for each
- [ ] Extract Phase 1–3 orchestration logic into `_run_single_target()` — fully self-contained, no shared state between targets
- [ ] Aggregate `TargetResult` objects into final `RunResult`
- [ ] Implement `_aggregate_status()` — all completed → `"completed"`, mixed → `"partial"`, all failed → `"failed"`
- [ ] Evaluate `fail_on` threshold across **all targets combined**
- [ ] Call `_write_reports()` and `_send_notifications()` after all targets complete

### Exporter updates [MODIFY]
- [ ] `MarkdownExporter` — add per-target sections + combined summary across all targets
- [ ] `PdfExporter` — add per-target sections + combined summary
- [ ] `HtmlExporter` — add per-target sections + combined summary

---

## 4.2: Boolean-Based Blind SQL Injection — `testers/blind_sql_tester.py` [NEW]

### When to run
- [ ] Only test endpoints that `InjectionTester` tested for SQL injection AND produced no content signal on
- [ ] Read `no_signal_endpoints` list from `ResultCollector` (populated by `InjectionTester`)

### Boolean probe pairs
- [ ] Define `BOOLEAN_PAIRS`: `("' AND '1'='1", "' AND '1'='2")`, `("' AND 1=1--", "' AND 1=2--")`, `("1 AND 1=1", "1 AND 1=2")`, `("' OR 'securepro'='securepro", "' OR 'securepro'='nope")`
- [ ] For each pair, send both payloads `probe_count` times (default: `5`) and collect responses

### Detection logic
- [ ] Implement `_evaluate_pair(true_responses, false_responses, baseline)`
  - True responses must match baseline body length (within 50 bytes)
  - False responses must consistently differ from baseline (> 50 bytes difference)
- [ ] Implement `_is_vulnerable(endpoint, baseline)` — require **majority** of pairs to confirm (≥ `len(BOOLEAN_PAIRS) // 2 + 1`)
- [ ] Finding severity: **High**

### Config support
- [ ] Add `blind_sql` block to `injection` config (`enabled: bool`, `probe_count: int`)
- [ ] Default `enabled: True`, `probe_count: 5`

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` conforming to `BaseTester` interface
- [ ] Runs after `InjectionTester` in the tester pipeline

---

## 4.3: Second-Order Injection — `testers/second_order_tester.py` [NEW]

### Auto-detection of write-read pairs
- [ ] Define `SECOND_ORDER_FIELD_NAMES` (`name`, `username`, `email`, `title`, `description`, `bio`, `comment`, `query`, `search`, `message`, `body`)
- [ ] Implement `_get_injectable_fields(family)` — filter family's known fields against field name list
- [ ] Reuse `IDORTester`'s resource family grouping for write-read pair identification

### Probe flow
- [ ] Step 1 — Write payload to create endpoint via POST (inject into all eligible fields)
- [ ] Extract resource ID from write response
- [ ] Step 2 — Trigger each read/process endpoint in the resource family
- [ ] Evaluate trigger response for content + corroborating signals (reuse `InjectionTester` evaluation logic)
- [ ] Cleanup — DELETE created resource regardless of finding outcome

### Payload generation
- [ ] Request payloads from LLM via `generate_payloads(endpoint, "second_order")`
- [ ] Validate all payloads through `PayloadValidator` before dispatch

### Finding generation
- [ ] Apply same two-signal elevation logic as `InjectionTester`
- [ ] Severity: Critical for SQL, High for XSS/command injection

### Config support
- [ ] Add `second_order` block to `injection` config (`enabled: bool`, `write_read_pairs: list`)
- [ ] Support explicit `write_read_pairs` config or auto-detection (default)
- [ ] Default `enabled: True`

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` conforming to `BaseTester` interface
- [ ] Runs after `BlindSQLTester` in the tester pipeline

---

## 4.4: DOM-Based XSS — `testers/dom_xss_tester.py` [NEW]

### Dependency handling
- [ ] Playwright is an optional dependency — `pip install securepro[dom]`
- [ ] If `dom_xss.enabled: True` and Playwright not installed → log clear error, skip DOM XSS, note in report
- [ ] Add `[project.optional-dependencies]` section: `dom = ["playwright>=1.44"]`

### Endpoint selection
- [ ] Define `DOM_XSS_PARAM_PATTERNS` — match query params like `q`, `query`, `search`, `redirect`, `url`, `next`, `return`, `ref`, `page`
- [ ] Implement `_select_targets(endpoints)` — filter GET endpoints with injectable query parameters

### Browser session
- [ ] Implement `_test_endpoint(endpoint)` as async method:
  - Generate unique probe ID (`securepro-{uuid8}`)
  - Create marker payload: `<img src=x id="{probe_id}" onerror="window.__securepro_xss=true">`
  - Inject payload into query string/fragment
  - Launch headless browser (configurable: `chromium` | `firefox` | `webkit`)
  - Navigate to URL, wait for `networkidle`
  - Check `window.__securepro_xss` for JS execution signal
  - Check DOM for unescaped marker element via `querySelector`
  - Close browser
- [ ] JS execution detected → severity **High**
- [ ] DOM injection without JS execution → severity **Medium**
- [ ] Clean page → return `None`

### Concurrency
- [ ] Cap at **3 simultaneous browser sessions** via `asyncio.Semaphore(3)`
- [ ] Implement `_run_async(endpoints)` with `asyncio.gather()`
- [ ] Bridge sync/async in `run()` via `asyncio.run()`

### Config support
- [ ] Add `dom_xss` block to config (`enabled: bool`, `browser: str`, `timeout_ms: int`)
- [ ] Default `enabled: False`, `browser: "chromium"`, `timeout_ms: 5000`

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` conforming to `BaseTester` interface
- [ ] Runs last in the tester pipeline
- [ ] Skipped entirely if `dom_xss.enabled` is `False` or Playwright not installed

---

## 4.5: Notifiers — `notifiers/` [NEW]

### Base interface — `notifiers/base_notifier.py`
- [ ] Define `BaseNotifier` abstract class with `notify(result, config) -> bool`
- [ ] Implement `_should_fire(result, on_list)` — check if run outcome matches `on` triggers (`completed`, `threshold_breached`, `failed`)

### Slack notifier — `notifiers/slack_notifier.py`
- [ ] Implement `SlackNotifier.notify()` — POST to Slack Incoming Webhook URL
- [ ] Implement `_format_message(result)` — include target labels, overall risk rating, finding counts by severity, duration
- [ ] Implement `_build_blocks(result)` — Slack Block Kit with per-target severity breakdown for multi-target runs
- [ ] Return `True` on success (`200`), handle errors gracefully

### Webhook notifier — `notifiers/webhook_notifier.py`
- [ ] Implement `WebhookNotifier.notify()` — POST full `RunResult` as JSON to configured URL
- [ ] Set headers: `Content-Type: application/json`, `User-Agent: SecureProbe/4.0`
- [ ] Return `True` on success (status < 300), handle errors gracefully

### Notification dispatch
- [ ] Implement `_send_notifications(result, config)` — iterate configured notifiers, call `.notify()`, collect sent list
- [ ] Catch all exceptions per notifier — log warning, continue, never fail the run
- [ ] Populate `RunResult.notifications_sent` with names of successfully fired notifiers

### Config support
- [ ] Add `notify` optional block to `RunConfig` with `slack` and `webhook` sub-blocks
- [ ] `slack` config: `webhook_url`, `on` (list of trigger events)
- [ ] `webhook` config: `url`, `on` (list of trigger events)
- [ ] Either, both, or neither can be active per run

---

## 4.6: Orchestrator Updates — `orchestrator.py` [MODIFY]

- [ ] Add `BlindSQLTester`, `SecondOrderTester`, `DOMXSSTester` to `TESTERS` list
- [ ] Updated run order: `MisconfigTester` → `AuthTester` → `DataExposureTester` → `RateLimitTester` → `IDORTester` → `InjectionTester` → `BlindSQLTester` → `SecondOrderTester` → `DOMXSSTester`
- [ ] `BlindSQLTester` reads `no_signal_endpoints` from `ResultCollector`
- [ ] `DOMXSSTester` is **skipped** if `dom_xss.enabled` is `False` or Playwright not installed
- [ ] Accept per-target config for multi-target orchestration

---

## 4.7: Result Collector Updates — `result_collector.py` [MODIFY]

- [ ] Add `no_signal_endpoints` list — populated by `InjectionTester` for endpoints with no SQL content signal
- [ ] Support `TargetResult` aggregation for multi-target runs

---

## 4.8: Dependencies — `pyproject.toml` [MODIFY]

- [ ] No new required dependencies
- [ ] Add optional dependency group: `[project.optional-dependencies]` → `dom = ["playwright>=1.44"]`
- [ ] Document install: `pip install securepro[dom]` then `playwright install chromium`

---

## 4.9: Error Handling (Phase 4 Scenarios)

### Multi-target
- [ ] One target entirely unreachable → mark `TargetResult.status` as `"failed"`, continue with remaining targets
- [ ] Exporter fails for one format → log warning, skip, write remaining formats

### Blind SQL
- [ ] All probes return identical responses for true and false payloads → skip endpoint, no finding, log debug

### Second-order
- [ ] Write succeeds but resource ID extraction fails → skip payload, attempt cleanup via DELETE on create endpoint, log warning

### DOM XSS
- [ ] Playwright not installed → log clear error, skip DOM XSS entirely, note in report
- [ ] Browser page timeout → skip that endpoint, log warning
- [ ] Browser crash → restart browser process, retry once, then skip endpoint

### Notifications
- [ ] Slack webhook returns non-2xx → log warning, continue, omit `"slack"` from `notifications_sent`
- [ ] Webhook connection refused → log warning, continue, omit `"webhook"` from `notifications_sent`

---

## 4.10: Testing

### Blind SQL tests — `tests/test_blind_sql.py` [NEW]
- [ ] `_evaluate_pair()` returns `True` when true responses match baseline and false responses consistently differ
- [ ] `_evaluate_pair()` returns `False` when both responses match baseline (not vulnerable)
- [ ] `_evaluate_pair()` returns `False` when responses vary inconsistently (noise)
- [ ] `_is_vulnerable()` requires majority of pairs to confirm before returning `True`
- [ ] `BlindSQLTester` only tests endpoints with no content signal from `InjectionTester`

### Second-order tests — `tests/test_second_order.py` [NEW]
- [ ] `_get_injectable_fields()` correctly identifies eligible field names
- [ ] Write-trigger-evaluate flow raises finding when trigger response contains content signal
- [ ] Write-trigger-evaluate flow returns `None` when trigger response is clean
- [ ] Cleanup is attempted for every written resource regardless of finding outcome

### DOM XSS tests — `tests/test_dom_xss.py` [NEW]
- [ ] `_select_targets()` correctly identifies endpoints with injectable query parameters
- [ ] Finding severity **High** when `window.__securepro_xss` is set to `true`
- [ ] Finding severity **Medium** when marker element exists in DOM but JS did not execute
- [ ] Returns `None` when page is clean
- [ ] Concurrency is capped at 3 simultaneous browser sessions

### Notifier tests — `tests/test_notifiers.py` [NEW]
- [ ] `SlackNotifier` sends correctly formatted payload to webhook URL
- [ ] `SlackNotifier` does not fire when run outcome is not in `on` list
- [ ] `WebhookNotifier` sends full `RunResult` JSON to configured URL
- [ ] Both notifiers return `False` and log warning on connection failure without raising
- [ ] `_send_notifications()` continues after one notifier fails

### Multi-target tests — `tests/test_multi_target.py` [NEW]
- [ ] Two-target run produces two `TargetResult` objects
- [ ] Findings from both targets appear in `RunResult.findings`
- [ ] `threshold_breached` is `True` if either target has a finding at threshold
- [ ] If one target fails, `RunResult.status` is `"partial"` not `"failed"`
- [ ] Legacy `base_url` config is correctly normalised to single-element `targets` list

### E2E validation
- [ ] Boolean blind SQL correctly identifies vulnerable endpoint that suppresses error output
- [ ] Boolean blind SQL produces zero false positives on parameterised endpoint
- [ ] Second-order injection detects stored payload triggered by downstream endpoint
- [ ] DOM XSS tester detects `alert()` execution on known-vulnerable test page
- [ ] Multi-target run aggregates findings from two targets into single report
- [ ] Multi-target run continues when one target is unreachable
- [ ] Slack notification sent within 5 seconds of run completion
- [ ] Webhook delivers full `RunResult` JSON correctly
- [ ] Single-target runs with legacy `base_url` config continue to work

---

## 4.11: Documentation & Polish

- [ ] Update `README.md` with Phase 4 features: blind SQL, second-order injection, DOM XSS, multi-target, notifications
- [ ] Document `targets` array config with examples (single and multi-target)
- [ ] Document `dom_xss` config and Playwright setup instructions
- [ ] Document `notify` config block (Slack + webhook) with examples
- [ ] Document `blind_sql` and `second_order` config options
- [ ] Document backwards compatibility: `base_url` → single-element `targets` list
- [ ] Update `securepro.yml.example` with all Phase 4 options
- [ ] Add docstrings to all new public methods
- [ ] Add type hints to all new modules
