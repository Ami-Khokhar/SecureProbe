# SecureProbe — Phase 3 Implementation To-Do List

> Derived from **Phase 3 PRD v3.0** and **Phase 3 Technical Specification v3.0** (March 2026)
> **Depends On:** Phase 2 (v2.0) complete and stable

---

## 3.1: Resource Registry — `result_collector.py` [MODIFY]

### Data model
- [ ] Define `TrackedResource` dataclass (`resource_id`, `create_endpoint`, `read_endpoint`, `update_endpoint`, `delete_endpoint`, `created_by`, `deleted`)
- [ ] Define `ResourceFamily` dataclass for grouping related CRUD endpoints by base path

### ResourceRegistry class
- [ ] Implement `ResourceRegistry.__init__()` — initialise empty `_resources` list
- [ ] Implement `register(resource)` — append `TrackedResource` to registry
- [ ] Implement `get_by_owner(owner)` — filter resources by `"user_a"` or `"user_b"`
- [ ] Implement `mark_deleted(resource_id)` — set `deleted = True` on matching resource
- [ ] Implement `undeleted()` — return all resources where `deleted == False`

### Integration
- [ ] Add `registry = ResourceRegistry()` attribute to `ResultCollector`
- [ ] `Orchestrator` passes `collector.registry` to `IDORTester` at instantiation

---

## 3.2: IDOR Tester — `testers/idor_tester.py` [NEW]

### Auto-detection logic
- [ ] Define `RESOURCE_PARAM_PATTERNS` for path parameter detection (`:id`, `{id}`, `[id]` and variants like `:userId`, `{postId}`)
- [ ] Implement `_is_resource_endpoint(endpoint)` — match endpoint path against parameter patterns
- [ ] Implement `_group_into_families(endpoints)` — group endpoints by base path (strip path params) into `ResourceFamily` objects

### Stage 1 — Resource creation
- [ ] Implement resource creation as UserA via `POST` endpoint with placeholder body
- [ ] Implement `_extract_id(response)` — try body fields (`id`, `_id`, `uuid`), then `Location` header
- [ ] Register each created resource in `ResourceRegistry`
- [ ] Log warning and skip family if ID extraction fails

### Stage 2 — Cross-user access
- [ ] Implement cross-user **read** attempt (UserB → GET UserA's resource) → expect `403` or `404`
- [ ] Implement cross-user **update** attempt (UserB → PUT UserA's resource) → expect `403` or `404`
- [ ] Implement cross-user **delete** attempt (UserB → DELETE UserA's resource) → expect `403` or `404`

### Finding generation
- [ ] UserB **reads** UserA's resource successfully → severity **High**
- [ ] UserB **updates** UserA's resource successfully → severity **Critical**
- [ ] UserB **deletes** UserA's resource successfully → severity **Critical**
- [ ] Response is unexpected but not `2xx` (e.g. different error code than expected) → severity **Medium**
- [ ] Response is `401` → treat as agent bug, not a finding (skip)

### Resource cleanup
- [ ] After Stage 2, call `DELETE` as UserA on every registered resource
- [ ] Mark deleted resources via `ResourceRegistry.mark_deleted()`
- [ ] Flag undeleted resources in the report with endpoint + ID for manual removal

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` conforming to `BaseTester` interface
- [ ] Accept `ResourceRegistry` from `Orchestrator` at init
- [ ] Handle network errors per endpoint — log warning, skip, continue

### Config support
- [ ] Add `idor` optional block to `RunConfig` Pydantic model
- [ ] Support `resources` list for explicit resource endpoint mapping
- [ ] Support `auto_detect` boolean (default: `True`)

---

## 3.3: Payload Validator — `llm/payload_validator.py` [NEW]

### Blocklist patterns
- [ ] SQL destructive — `DROP`, `DELETE`, `TRUNCATE`, `UPDATE ... SET`
- [ ] File read — `/etc/passwd`, `/etc/shadow`, `C:\Windows`
- [ ] Outbound connections — `curl`, `wget`, external URLs (except `127.0.0.1` / `localhost`)
- [ ] Executable XSS — `<script`, `javascript:`
- [ ] Shell destructive — `rm -rf`, `rmdir`, `mkfs`

### PayloadValidator class
- [ ] Implement `is_safe(payload)` — return `False` if any blocklist pattern matches (case-insensitive)
- [ ] Implement `filter(payloads)` — return tuple of `(safe_payloads, blocked_payloads)`
- [ ] Log blocked payloads at `WARNING` level

### Safety threshold
- [ ] If > 30% of generated payloads for an endpoint are blocked → log `ERROR`, skip that endpoint entirely
- [ ] Document safety rationale: LLM is generating unsafe payloads despite system prompt constraints

---

## 3.4: Injection Tester — `testers/injection_tester.py` [NEW]

### Input-bearing endpoint detection
- [ ] Implement `_is_input_bearing(endpoint)` — `POST`/`PUT`/`PATCH` always, `GET` only with query or path parameters
- [ ] Skip `GET` endpoints with no parameters entirely

### Baseline measurement
- [ ] Define `Baseline` dataclass (`status_code`, `avg_response_time_ms`, `body_length`)
- [ ] Implement `_measure_baseline(endpoint)` — send 3 clean requests, compute average response time

### Payload generation
- [ ] Call `LLMProvider.generate_payloads()` for each injection type per endpoint
- [ ] Pass endpoint method, path, parameter names, and injection type to LLM
- [ ] Enforce non-destructive payload rules in LLM system prompt:
  - No `DROP`/`DELETE`/`TRUNCATE`/`UPDATE` SQL
  - No system file reads
  - No outbound network requests
  - XSS uses inert markers only (`<img src=x>`)
  - Command injection uses `sleep`/`ping` timing probes only
- [ ] Validate all generated payloads through `PayloadValidator` before dispatch
- [ ] Respect `max_payloads_per_endpoint` config (default: `20`)

### Content signal detection

#### SQL Injection
- [ ] Implement `SQL_ERROR_PATTERNS` — regex list for DB error fingerprints (`sql syntax`, `unclosed quotation`, `pg_query()`, `sqlite3.operationalerror`, `ORA-XXXXX`, OLEDB, ODBC)
- [ ] Match response body against error patterns (case-insensitive)

#### Reflected XSS
- [ ] Implement `_xss_reflected(payload, response)` — check if payload appears unescaped in response body
- [ ] Implement `_xss_partial(payload, response)` — detect partial encoding (`<` present but `&lt;` absent)

#### Stored XSS
- [ ] Implement `_test_stored_xss(write_ep, read_ep)` — two-step probe
  - Step 1: Write inert marker payload (`<img src=x id="securepro-xss-probe">`) via POST/PUT
  - Step 2: Read back via GET (as UserB) and check for unescaped payload
- [ ] Only test on endpoints where field names suggest user-displayable content (`name`, `bio`, `comment`, `title`, `description`)
- [ ] Extract resource ID from write response for read URL construction
- [ ] Skip if write returns non-2xx

#### Command Injection
- [ ] No content signal for command injection — timing is the primary signal
- [ ] Use `sleep`/`ping` timing probes exclusively

### Corroborating signal detection
- [ ] Implement `_has_timing_anomaly(endpoint, payload, baseline, probe_count, threshold_multiplier)`
  - Send `probe_count` (default: `3`) repeated requests with the same payload
  - Return `True` only when **all** probes exceed `baseline.avg_response_time_ms × threshold_multiplier` (default: `3.0`)
- [ ] Implement `_has_status_anomaly(response, baseline)` — return `True` when status code differs from baseline

### Finding elevation logic
- [ ] No content signal → return `None` (discard)
- [ ] Content signal only (no corroborating) → return `"info"` (logged for review)
- [ ] Both signals present — apply severity map:
  - SQL injection → **Critical**
  - Reflected XSS → **High**
  - Stored XSS → **High**
  - Command injection → **High**
- [ ] Reflected XSS with status anomaly → downgrade to **Medium**
- [ ] Partial XSS encoding → severity **Low**

### Config support
- [ ] Add `injection` optional block to `RunConfig` Pydantic model
- [ ] Support `exclude_endpoints` list
- [ ] Support `max_payloads_per_endpoint` (default: `20`)
- [ ] Support `timing_probe_count` (default: `3`)
- [ ] Support `timing_threshold_multiplier` (default: `3.0`)

### Integration
- [ ] Implement `run(endpoints) -> list[Finding]` conforming to `BaseTester` interface
- [ ] Handle network errors gracefully — if all timing probes fail, discard timing signal, content-only → Info

---

## 3.5: Orchestrator Updates — `orchestrator.py` [MODIFY]

- [ ] Add `IDORTester` and `InjectionTester` to `TESTERS` list
- [ ] Run order: `MisconfigTester` → `AuthTester` → `DataExposureTester` → `RateLimitTester` → `IDORTester` → `InjectionTester`
- [ ] `IDORTester` runs before `InjectionTester` (creates resources injection tester may also probe; avoids duplicate creation)
- [ ] Pass `ResourceRegistry` from `ResultCollector` to `IDORTester` at instantiation

---

## 3.6: Account Manager Updates — `accounts/account_manager.py` [MODIFY]

- [ ] Ensure both UserA and UserB accounts remain active for the **full duration** of the run (do not clean up mid-run)
- [ ] Extend cleanup to also delete resources tracked in `ResourceRegistry.undeleted()`
- [ ] Flag undeleted resources prominently in the report (endpoint + ID) for manual removal

---

## 3.7: Error Handling (Phase 3 Scenarios)

- [ ] Resource creation fails for a family → skip that family, log warning, note in report
- [ ] ID extraction fails after resource creation → skip family, attempt deletion of unknown resource, log
- [ ] Resource deletion fails after IDOR test → mark in `ResourceRegistry.undeleted()`, flag in report with endpoint + ID
- [ ] LLM returns zero valid payloads after blocklist filtering → skip injection test for that endpoint, log warning
- [ ] More than 30% of payloads blocked → skip endpoint entirely, log error
- [ ] All timing probes fail (network timeout) → discard timing signal, content signal alone → Info only
- [ ] Stored XSS write succeeds but read fails → log warning, attempt cleanup of written resource, skip finding

---

## 3.8: Testing

### IDOR tests — `tests/test_idor.py` [NEW]
- [ ] Auto-detection correctly identifies resource families from a sample route list
- [ ] Auto-detection correctly skips endpoints with no path parameters
- [ ] ID extraction works for body `id` field, body `_id` field, and `Location` header
- [ ] Cross-user read returns **High** finding when UserB receives `200`
- [ ] Cross-user update returns **Critical** finding when UserB receives `200`
- [ ] Cross-user delete returns **Critical** finding when UserB receives `200`
- [ ] Returns `None` (no finding) when server correctly returns `403`
- [ ] Returns `None` (no finding) when server correctly returns `404`
- [ ] Cleanup deletes all registered resources after run

### Injection tests — `tests/test_injection.py` [NEW]
- [ ] `PayloadValidator.is_safe()` correctly blocks each pattern in the blocklist
- [ ] `PayloadValidator.is_safe()` correctly passes safe payloads
- [ ] `_evaluate()` returns `None` when no content signal is detected
- [ ] `_evaluate()` returns `"info"` when content signal present but no corroborating signal
- [ ] `_evaluate()` returns correct severity when both signals present
- [ ] `_xss_reflected()` returns `True` when payload appears unescaped in response
- [ ] `_xss_reflected()` returns `False` when payload is properly HTML-encoded
- [ ] `_has_timing_anomaly()` returns `True` only when all probes exceed threshold
- [ ] `_has_timing_anomaly()` returns `False` when only 1–2 of 3 probes exceed threshold
- [ ] Stored XSS probe skips endpoint when write returns non-2xx
- [ ] Stored XSS probe raises **High** finding when payload appears unescaped in read response
- [ ] If > 30% of payloads are blocked, endpoint is skipped and logged

### Integration / E2E
- [ ] IDOR tester correctly identifies a resource accessible cross-user on a deliberately vulnerable test app
- [ ] IDOR tester produces zero false positives on an app with correctly enforced access control
- [ ] Injection tester detects SQL injection on a known-vulnerable endpoint (e.g. SQLite-backed app with raw string concatenation)
- [ ] Injection tester produces no Critical or High findings on a correctly parameterised app
- [ ] No destructive payload is ever sent — validate every generated payload against blocklist before dispatch
- [ ] Phase 3 full run completes in under **8 minutes** for an app with up to 30 routes

---

## 3.9: Documentation & Polish

- [ ] Update `README.md` with Phase 3 features: IDOR testing, injection testing, payload safety, config options
- [ ] Document IDOR config block (`resources`, `auto_detect`) with examples
- [ ] Document injection config block (`exclude_endpoints`, `max_payloads_per_endpoint`, `timing_probe_count`, `timing_threshold_multiplier`) with examples
- [ ] Document safety constraints and non-destructive payload guarantees
- [ ] Add docstrings to all new public methods
- [ ] Add type hints to all new modules
