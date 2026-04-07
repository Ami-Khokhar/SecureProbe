# SecureProbe — Technical Specification
## Phase 4

**Version:** 4.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 3 (v3.0) complete and stable

---

## 1. What Changes from Phase 3

Phase 4 is the largest structural change since Phase 1. Multi-target support touches `agent.py`, `orchestrator.py`, `result_collector.py`, and all exporters. Everything else is additive.

New files:

- `testers/dom_xss_tester.py`
- `testers/blind_sql_tester.py`
- `testers/second_order_tester.py`
- `notifiers/__init__.py`
- `notifiers/base_notifier.py`
- `notifiers/slack_notifier.py`
- `notifiers/webhook_notifier.py`
- `models/target_result.py`

Modified files:

- `agent.py` — multi-target orchestration loop
- `orchestrator.py` — registers new testers, accepts per-target config
- `result_collector.py` — `TargetResult` aggregation
- `config_loader.py` — `targets` array + backwards compat for `base_url`
- `exporters/markdown_exporter.py` — per-target sections
- `exporters/pdf_exporter.py` — per-target sections
- `exporters/html_exporter.py` — per-target sections

---

## 2. Updated Project Structure

```
securepro/
├── securepro/
│   ├── __init__.py
│   ├── agent.py                          # modified — multi-target loop
│   ├── orchestrator.py                   # modified — new testers
│   ├── static_analyzer.py
│   ├── result_collector.py               # modified — TargetResult
│   ├── cli.py
│   ├── config_loader.py                  # modified — targets + compat
│   │
│   ├── models/
│   │   ├── __init__.py
│   │   ├── finding.py                    # moved from inline dataclasses
│   │   ├── run_result.py                 # moved + extended
│   │   └── target_result.py             # new
│   │
│   ├── testers/
│   │   ├── base_tester.py
│   │   ├── misconfig_tester.py
│   │   ├── auth_tester.py
│   │   ├── data_exposure_tester.py
│   │   ├── rate_limit_tester.py
│   │   ├── idor_tester.py
│   │   ├── injection_tester.py
│   │   ├── blind_sql_tester.py          # new
│   │   ├── second_order_tester.py       # new
│   │   └── dom_xss_tester.py            # new
│   │
│   ├── llm/
│   │   ├── base_provider.py
│   │   ├── claude_provider.py
│   │   ├── report_writer.py
│   │   └── payload_validator.py
│   │
│   ├── accounts/
│   │   └── account_manager.py
│   │
│   ├── notifiers/                        # new
│   │   ├── __init__.py
│   │   ├── base_notifier.py
│   │   ├── slack_notifier.py
│   │   └── webhook_notifier.py
│   │
│   └── exporters/
│       ├── markdown_exporter.py          # modified
│       ├── pdf_exporter.py               # modified
│       └── html_exporter.py             # modified
│
├── templates/
│   └── securepro_github_actions.yml
│
├── tests/
│   ├── test_misconfig.py
│   ├── test_auth.py
│   ├── test_data_exposure.py
│   ├── test_rate_limit.py
│   ├── test_idor.py
│   ├── test_injection.py
│   ├── test_blind_sql.py                # new
│   ├── test_second_order.py             # new
│   ├── test_dom_xss.py                  # new
│   ├── test_notifiers.py                # new
│   └── test_multi_target.py             # new
│
├── pyproject.toml                        # updated — playwright optional dep
├── README.md
├── securepro.yml.example
└── .env.example
```

---

## 3. Multi-Target Architecture

### 3.1 agent.py Changes

`agent.run()` now accepts either the legacy single-target config or a `targets` array. Config normalisation happens in `config_loader.py` before `agent.run()` is called — by the time execution reaches `agent.py`, the config is always a list of `TargetConfig` objects, even if there is only one.

```python
def run(config: RunConfig) -> RunResult:
    target_results: list[TargetResult] = []

    for target in config.targets:
        result = _run_single_target(target, config.shared)
        target_results.append(result)

    all_findings = [f for tr in target_results for f in tr.findings]
    threshold_breached = ResultCollector.evaluate_threshold(all_findings, config.fail_on)

    run_result = RunResult(
        status=_aggregate_status(target_results),
        targets=target_results,
        findings=all_findings,
        threshold_breached=threshold_breached,
        ...
    )

    _write_reports(run_result, config)
    _send_notifications(run_result, config)

    return run_result
```

`_run_single_target()` is the Phase 1–3 orchestration logic extracted into a function. It creates accounts, runs testers, collects findings, cleans up, and returns a `TargetResult`. It is entirely self-contained — no shared state between target runs.

### 3.2 Config Normalisation

```python
class ConfigLoader:
    def load(self, path: str, overrides: dict) -> RunConfig:
        with open(path) as f:
            raw = yaml.safe_load(f)

        # Backwards compat — promote legacy single-target keys to targets list
        if "base_url" in raw and "targets" not in raw:
            raw["targets"] = [{
                "base_url": raw.pop("base_url"),
                "signup_endpoint": raw.pop("signup_endpoint", None),
                "routes": raw.pop("routes", []),
                "codebase_path": raw.pop("codebase_path", None),
                "label": "default"
            }]

        raw.update({k: v for k, v in overrides.items() if v is not None})
        return RunConfig(**raw)
```

### 3.3 TargetResult

```python
@dataclass
class TargetResult:
    label: str
    base_url: str
    status: Literal["completed", "failed", "partial"]
    findings: list[Finding]
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    risk_rating: Literal["critical", "high", "medium", "low", "none"]
    error: str | None = None

    def compute_risk_rating(self) -> str:
        if not self.findings:
            return "none"
        severity_order = ["info", "low", "medium", "high", "critical"]
        highest = max(self.findings, key=lambda f: severity_order.index(f.severity))
        return highest.severity
```

### 3.4 Status Aggregation

```python
def _aggregate_status(target_results: list[TargetResult]) -> str:
    statuses = {tr.status for tr in target_results}
    if statuses == {"completed"}:
        return "completed"
    if "completed" in statuses:
        return "partial"
    return "failed"
```

---

## 4. BlindSQLTester

### 4.1 When It Runs

`BlindSQLTester` runs after `InjectionTester`. It only tests endpoints that `InjectionTester` tested for SQL injection AND produced no content signal on. This avoids re-testing endpoints where error-based detection already worked.

`InjectionTester` passes a `no_signal_endpoints` list to `ResultCollector` which `BlindSQLTester` reads at startup.

### 4.2 Boolean Probe Pairs

```python
BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("' AND 1=1--", "' AND 1=2--"),
    ("1 AND 1=1", "1 AND 1=2"),
    ("' OR 'securepro'='securepro", "' OR 'securepro'='nope"),
]
```

For each pair, both payloads are sent `probe_count` times (default 5) and responses are collected.

### 4.3 Detection Logic

```python
def _evaluate_pair(
    self,
    true_responses: list[httpx.Response],
    false_responses: list[httpx.Response],
    baseline: Baseline,
) -> bool:
    # True responses should match baseline, false responses should differ
    true_lengths = [len(r.content) for r in true_responses]
    false_lengths = [len(r.content) for r in false_responses]

    avg_true = sum(true_lengths) / len(true_lengths)
    avg_false = sum(false_lengths) / len(false_lengths)

    # Require consistent difference across all probes
    all_true_match_baseline = all(
        abs(l - baseline.body_length) < 50 for l in true_lengths
    )
    all_false_differ = all(
        abs(l - baseline.body_length) > 50 for l in false_lengths
    )

    return all_true_match_baseline and all_false_differ

def _is_vulnerable(self, endpoint: Endpoint, baseline: Baseline) -> bool:
    confirmed_pairs = 0
    for true_payload, false_payload in BOOLEAN_PAIRS:
        true_rs = [self._request(..., payload=true_payload) for _ in range(self.config.probe_count)]
        false_rs = [self._request(..., payload=false_payload) for _ in range(self.config.probe_count)]
        if self._evaluate_pair(true_rs, false_rs, baseline):
            confirmed_pairs += 1

    # Require majority of pairs to confirm — reduces false positives
    return confirmed_pairs >= (len(BOOLEAN_PAIRS) // 2) + 1
```

Finding severity: **High** — blind SQL injection is exploitable regardless of whether error output is visible.

---

## 5. SecondOrderTester

### 5.1 Auto-Detection of Write-Read Pairs

Reuses `IDORTester`'s resource family grouping. For each family, `SecondOrderTester` identifies fields eligible for second-order injection:

```python
SECOND_ORDER_FIELD_NAMES = [
    "name", "username", "email", "title", "description",
    "bio", "comment", "query", "search", "message", "body"
]

def _get_injectable_fields(self, family: ResourceFamily) -> list[str]:
    # From static analysis or route description
    return [f for f in family.known_fields if f in SECOND_ORDER_FIELD_NAMES]
```

### 5.2 Probe Flow

```python
def _test_family(self, family: ResourceFamily) -> list[Finding]:
    findings = []
    payloads = self.llm.generate_payloads(family.create_endpoint, "second_order")
    safe_payloads, _ = self.validator.filter(payloads)

    for payload in safe_payloads:
        # Step 1 — write
        write_r = self._request(
            "POST", family.create_endpoint.url,
            body={field: payload for field in self._get_injectable_fields(family)}
        )
        if write_r.status_code not in (200, 201):
            continue

        resource_id = self._extract_id(write_r)

        # Step 2 — trigger each read/process endpoint
        for trigger_ep in family.trigger_endpoints:
            trigger_r = self._request("GET", trigger_ep.url_with_id(resource_id))
            finding = self._evaluate(payload, trigger_r, trigger_ep)
            if finding:
                findings.append(finding)

        # Cleanup
        if family.delete_endpoint:
            self._request("DELETE", family.delete_endpoint.url_with_id(resource_id))

    return findings
```

### 5.3 Evaluation

Uses the same two-signal evaluation as `InjectionTester` — content signal required, corroborating signal (timing or status anomaly) required for elevation above Info. Severity matches the injection type detected: Critical for SQL, High for XSS or command injection.

---

## 6. DOMXSSTester

### 6.1 Dependency

Playwright is an optional dependency. If `dom_xss.enabled` is `True` and Playwright is not installed, the run logs a clear error and skips DOM XSS testing without failing.

```toml
[project.optional-dependencies]
dom = ["playwright>=1.44"]
```

Install with: `pip install securepro[dom]` then `playwright install chromium`.

### 6.2 Endpoint Selection

DOM XSS testing targets `GET` endpoints where:

- The URL contains a query parameter placeholder (`?q=`, `?search=`, `?redirect=`, `?url=`, `?next=`)
- Or the route description mentions user-visible output

```python
DOM_XSS_PARAM_PATTERNS = [
    r"[?&](q|query|search|s|term|keyword|redirect|url|next|return|ref|page)=",
]
```

### 6.3 Browser Session

```python
async def _test_endpoint(self, endpoint: Endpoint) -> Finding | None:
    probe_id = f"securepro-{uuid4().hex[:8]}"
    marker_payload = f'<img src=x id="{probe_id}" onerror="window.__securepro_xss=true">'

    url = self._inject_payload(endpoint.url, marker_payload)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        xss_triggered = False

        # Listen for dialog (alert/confirm/prompt)
        page.on("dialog", lambda d: d.dismiss())

        await page.goto(url, timeout=self.config.timeout_ms)
        await page.wait_for_load_state("networkidle")

        # Check if our marker caused JS execution
        xss_triggered = await page.evaluate("() => !!window.__securepro_xss")

        # Also check for unescaped marker in DOM
        element = await page.query_selector(f"#{probe_id}")
        dom_injected = element is not None

        await browser.close()

    if xss_triggered:
        return Finding(severity="high", ...)
    if dom_injected:
        return Finding(severity="medium", ...)   # injected but not executed
    return None
```

### 6.4 Concurrency

Browser sessions are resource-intensive. `DOMXSSTester` processes at most 3 endpoints concurrently using `asyncio.Semaphore(3)`. The outer `run()` method bridges sync/async:

```python
def run(self, endpoints: list[Endpoint]) -> list[Finding]:
    targets = self._select_targets(endpoints)
    return asyncio.run(self._run_async(targets))

async def _run_async(self, endpoints: list[Endpoint]) -> list[Finding]:
    sem = asyncio.Semaphore(3)
    async def bounded(ep):
        async with sem:
            return await self._test_endpoint(ep)
    results = await asyncio.gather(*[bounded(ep) for ep in endpoints])
    return [f for f in results if f is not None]
```

---

## 7. Notifiers

### 7.1 Base Interface

```python
class BaseNotifier(ABC):
    @abstractmethod
    def notify(self, result: RunResult, config: NotifyConfig) -> bool:
        # Returns True if notification was sent successfully
        ...
```

### 7.2 SlackNotifier

```python
class SlackNotifier(BaseNotifier):
    def notify(self, result: RunResult, config: SlackConfig) -> bool:
        if not self._should_fire(result, config.on):
            return False

        payload = {
            "text": self._format_message(result),
            "blocks": self._build_blocks(result)
        }

        r = httpx.post(config.webhook_url, json=payload, timeout=10)
        return r.status_code == 200

    def _format_message(self, result: RunResult) -> str:
        targets = ", ".join(t.label for t in result.targets)
        counts = self._count_by_severity(result.findings)
        return (
            f"SecureProbe run complete — {targets}\n"
            f"Risk: {self._overall_risk(result).upper()}  |  "
            f"{len(result.findings)} findings "
            f"({counts.get('critical', 0)} critical, {counts.get('high', 0)} high)\n"
            f"Duration: {self._format_duration(result.duration_seconds)}"
        )
```

Slack blocks include a severity breakdown per target when there are multiple targets.

### 7.3 WebhookNotifier

```python
class WebhookNotifier(BaseNotifier):
    def notify(self, result: RunResult, config: WebhookConfig) -> bool:
        if not self._should_fire(result, config.on):
            return False

        r = httpx.post(
            config.url,
            json=result.to_dict(),   # full RunResult as JSON
            timeout=10,
            headers={"Content-Type": "application/json", "User-Agent": "SecureProbe/4.0"}
        )
        return r.status_code < 300
```

### 7.4 Notification Dispatch

```python
def _send_notifications(result: RunResult, config: RunConfig) -> list[str]:
    sent = []
    notifiers = []

    if config.notify.slack:
        notifiers.append((SlackNotifier(), config.notify.slack))
    if config.notify.webhook:
        notifiers.append((WebhookNotifier(), config.notify.webhook))

    for notifier, notifier_config in notifiers:
        try:
            success = notifier.notify(result, notifier_config)
            if success:
                sent.append(notifier.__class__.__name__)
        except Exception as e:
            logger.warning(f"Notification failed: {e}")

    return sent
```

Notification failures never propagate — they are caught, logged, and the run result is returned normally.

---

## 8. Updated Tester Run Order

```python
TESTERS = [
    MisconfigTester,
    AuthTester,
    DataExposureTester,
    RateLimitTester,
    IDORTester,
    InjectionTester,
    BlindSQLTester,        # Phase 4 — runs after InjectionTester
    SecondOrderTester,     # Phase 4 — runs after BlindSQLTester
    DOMXSSTester,          # Phase 4 — runs last (optional, browser-based)
]
```

`DOMXSSTester` is skipped entirely if `dom_xss.enabled` is `False` or Playwright is not installed.

---

## 9. Updated Dependencies

```toml
[project]
dependencies = [
    # existing
    "httpx>=0.27",
    "anthropic>=0.28",
    "python-jose>=3.3",
    "pydantic>=2.0",
    "reportlab>=4.0",
    "python-dotenv>=1.0",
    "rich>=13.0",
    "pyyaml>=6.0",
    "click>=8.1",
]

[project.optional-dependencies]
dom = ["playwright>=1.44"]
```

No new required dependencies. Playwright is optional — the core package installs and runs without it.

---

## 10. Error Handling

| Failure scenario | Behaviour |
|-----------------|-----------|
| One target entirely unreachable | Mark that `TargetResult.status` as `"failed"`, continue with remaining targets |
| `BlindSQLTester` — all probes return identical responses for true and false payloads | Skip endpoint, no finding, log debug |
| `SecondOrderTester` — write succeeds but resource ID cannot be extracted | Skip payload, attempt cleanup via DELETE on create endpoint, log warning |
| `DOMXSSTester` — Playwright not installed | Log clear error message, skip DOM XSS entirely, note in report |
| `DOMXSSTester` — browser page timeout | Skip that endpoint, log warning |
| `DOMXSSTester` — browser crash | Restart browser process, retry once, then skip endpoint |
| Slack notification — webhook returns non-2xx | Log warning, continue, omit "slack" from `notifications_sent` |
| Webhook notification — connection refused | Log warning, continue, omit "webhook" from `notifications_sent` |
| Exporter fails for one format | Log warning, skip that format, write remaining formats |

---

## 11. Testing

### test_blind_sql.py

- `_evaluate_pair()` returns `True` when true responses match baseline and false responses consistently differ
- `_evaluate_pair()` returns `False` when both responses match baseline (not vulnerable)
- `_evaluate_pair()` returns `False` when responses vary inconsistently (noise)
- `_is_vulnerable()` requires majority of pairs to confirm before returning `True`
- `BlindSQLTester` only tests endpoints that `InjectionTester` found no content signal on

### test_second_order.py

- `_get_injectable_fields()` correctly identifies eligible field names
- Write-trigger-evaluate flow raises finding when trigger response contains content signal
- Write-trigger-evaluate flow raises `None` when trigger response is clean
- Cleanup is attempted for every written resource regardless of finding outcome

### test_dom_xss.py

- `_select_targets()` correctly identifies endpoints with injectable query parameters
- Finding of severity High is raised when `window.__securepro_xss` is set to `true`
- Finding of severity Medium is raised when marker element exists in DOM but JS did not execute
- `None` is returned when page is clean
- Concurrency is capped at 3 simultaneous browser sessions

### test_notifiers.py

- `SlackNotifier` sends correctly formatted payload to webhook URL
- `SlackNotifier` does not fire when run outcome is not in `on` list
- `WebhookNotifier` sends full `RunResult` JSON to configured URL
- Both notifiers return `False` and log warning on connection failure without raising
- `_send_notifications()` continues after one notifier fails

### test_multi_target.py

- Two-target run produces two `TargetResult` objects
- Findings from both targets appear in `RunResult.findings`
- `threshold_breached` is `True` if either target has a finding at threshold
- If one target fails, `RunResult.status` is `"partial"` not `"failed"`
- Legacy `base_url` config is correctly normalised to single-element `targets` list

---

## 12. Run Time Estimates (Phase 4, 30 routes per target)

| Component | Single target | Two targets |
|-----------|--------------|-------------|
| MisconfigTester | ~15s | ~30s |
| AuthTester | ~30s | ~60s |
| DataExposureTester | ~20s | ~40s |
| RateLimitTester | ~30s | ~60s |
| IDORTester | ~60s | ~120s |
| InjectionTester | ~180s | ~360s |
| BlindSQLTester | ~60s | ~120s |
| SecondOrderTester | ~60s | ~120s |
| DOMXSSTester (if enabled) | ~90s | ~180s |
| Report generation + notifications | ~25s | ~30s |
| **Total (DOM disabled)** | **~8 min** | **~15 min** |
| **Total (DOM enabled)** | **~10 min** | **~18 min** |

Targets run sequentially. Multi-target runs scale roughly linearly with target count.
