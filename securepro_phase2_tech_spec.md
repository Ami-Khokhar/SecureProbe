# SecureProbe — Technical Specification
## Phase 2

**Version:** 2.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 1 (v1.0) complete and stable

---

## 1. What Changes from Phase 1

Phase 2 is additive. The orchestrator, account manager, static analyzer, base tester, and LLM provider interface are all unchanged. The following are added:

- `testers/rate_limit_tester.py` — new tester module
- `exporters/html_exporter.py` — new report exporter
- `cli.py` — new CLI entrypoint
- `config_loader.py` — YAML config parser for CLI usage
- `RunResult.threshold_breached` — one new field on the existing dataclass
- `.github/workflows/securepro.yml` — pre-built CI workflow (ships in the package as a template)

No existing files are modified except `orchestrator.py` (to register the new tester) and `result_collector.py` (to evaluate the threshold flag).

---

## 2. Updated Project Structure

```
securepro/
├── securepro/
│   ├── __init__.py
│   ├── agent.py
│   ├── orchestrator.py           # modified — registers RateLimitTester
│   ├── static_analyzer.py
│   ├── result_collector.py       # modified — threshold evaluation
│   ├── cli.py                    # new
│   ├── config_loader.py          # new
│   │
│   ├── testers/
│   │   ├── base_tester.py
│   │   ├── misconfig_tester.py
│   │   ├── auth_tester.py
│   │   ├── data_exposure_tester.py
│   │   └── rate_limit_tester.py  # new
│   │
│   ├── llm/
│   │   ├── base_provider.py
│   │   ├── claude_provider.py
│   │   └── report_writer.py
│   │
│   ├── accounts/
│   │   └── account_manager.py
│   │
│   └── exporters/
│       ├── markdown_exporter.py
│       ├── pdf_exporter.py
│       └── html_exporter.py      # new
│
├── templates/
│   └── securepro_github_actions.yml   # new — CI template
│
├── tests/
│   ├── test_misconfig.py
│   ├── test_auth.py
│   ├── test_data_exposure.py
│   └── test_rate_limit.py        # new
│
├── pyproject.toml                # updated — new CLI entry point
├── README.md
├── securepro.yml.example         # new
└── .env.example
```

---

## 3. RateLimitTester

### 3.1 Responsibilities

- Identify which endpoints to target (from config or auto-detection)
- Send a rapid burst of requests to each target endpoint
- Evaluate the response sequence for the presence of a `429` after the expected threshold
- Emit a `Finding` for each endpoint that fails to rate limit

### 3.2 Auto-detection Logic

When no explicit endpoint list is provided in config, `RateLimitTester` selects endpoints using this logic:

```python
RATE_LIMIT_KEYWORDS = [
    "login", "signin", "signup", "register",
    "reset", "forgot", "verify", "token", "refresh"
]

def _should_test(self, endpoint: Endpoint) -> bool:
    path_lower = endpoint.path.lower()
    if any(kw in path_lower for kw in RATE_LIMIT_KEYWORDS):
        return True
    if endpoint.method == "GET" and not endpoint.auth_required:
        return False
    return False
```

### 3.3 Burst Execution

```python
@dataclass
class RateLimitConfig:
    endpoints: list[str] | None = None   # None = auto-detect
    requests_per_burst: int = 25
    burst_window_ms: int = 2000
    expect_429_after: int = 10

class RateLimitTester(BaseTester):
    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        targets = self._resolve_targets(endpoints)
        for endpoint in targets:
            finding = self._test_endpoint(endpoint)
            if finding:
                self.findings.append(finding)
        return self.findings

    def _test_endpoint(self, endpoint: Endpoint) -> Finding | None:
        responses = []
        for i in range(self.config.rate_limit.requests_per_burst):
            r = self._request(endpoint.method, self._build_url(endpoint))
            responses.append((i + 1, r.status_code))

        first_429 = next(
            (i for i, code in responses if code == 429),
            None
        )

        if first_429 is None:
            return self._make_finding(endpoint, "no_429", responses)
        if first_429 > self.config.rate_limit.expect_429_after:
            return self._make_finding(endpoint, "late_429", responses, first_429)
        return None   # rate limiting is working correctly
```

### 3.4 Finding Generation

Two finding types are emitted:

| Type | Severity | Title |
|------|----------|-------|
| `no_429` | High | Rate limiting not enforced on `{endpoint}` |
| `late_429` | Medium | Rate limiting threshold too permissive on `{endpoint}` |

`no_429` is High because an unprotected auth endpoint is directly exploitable for credential stuffing. `late_429` is Medium because a threshold exists but may be set too loosely to prevent abuse.

### 3.5 Request Construction for Auth Endpoints

For endpoints that require a body (e.g. a login endpoint expecting `email` + `password`), the tester sends a minimal valid-looking body using placeholder values. It does not attempt to authenticate — the goal is purely to trigger the rate limiter, not to find valid credentials.

```python
PLACEHOLDER_BODIES = {
    "login":   {"email": "probe@securepro.test", "password": "ProbePass123!"},
    "signup":  {"email": "probe@securepro.test", "password": "ProbePass123!", "name": "Probe"},
    "reset":   {"email": "probe@securepro.test"},
    "verify":  {"token": "000000"},
    "default": {"email": "probe@securepro.test"},
}
```

---

## 4. Severity Threshold Flag

### 4.1 Where it lives

`ResultCollector` gains a `evaluate_threshold()` method called at the end of every run.

```python
class ResultCollector:
    SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

    def evaluate_threshold(
        self,
        findings: list[Finding],
        fail_on: str | None
    ) -> bool:
        if fail_on is None:
            return False
        threshold_index = self.SEVERITY_ORDER.index(fail_on)
        return any(
            self.SEVERITY_ORDER.index(f.severity) >= threshold_index
            for f in findings
        )
```

`RunResult.threshold_breached` is set to the return value of this call.

### 4.2 How it propagates to the CLI

```python
# cli.py — simplified
result = agent.run(config)

if result.threshold_breached:
    sys.exit(1)
elif result.status == "failed":
    sys.exit(2)
else:
    sys.exit(0)
```

`agent.run()` itself always returns normally — it never raises on a threshold breach. Exit code handling is the CLI's responsibility, keeping the Python API side-effect-free.

---

## 5. CLI

### 5.1 Entry Point

Registered in `pyproject.toml`:

```toml
[project.scripts]
securepro = "securepro.cli:main"
```

Also runnable as `python -m securepro`.

### 5.2 CLI Flags

```
Usage: securepro [OPTIONS]

Options:
  --config PATH          Path to securepro.yml config file [required]
  --base-url TEXT        Override base_url from config
  --fail-on TEXT         Override fail_on from config [critical|high|medium|low]
  --output-path PATH     Override output_path from config
  --output-format TEXT   Comma-separated: markdown,pdf,html
  --quiet                Suppress all output except exit code
  --help                 Show this message and exit
```

### 5.3 Config File Schema (YAML)

```yaml
# securepro.yml
base_url: https://staging.yourapp.com
signup_endpoint: /api/auth/signup
codebase_path: ./src          # optional
routes: []                    # optional

llm_provider: claude          # optional, default: claude
output_format:
  - markdown
  - html
output_path: ./reports
fail_on: high                 # optional

rate_limit:
  endpoints:                  # optional — omit for auto-detection
    - /api/auth/login
    - /api/auth/signup
  requests_per_burst: 25
  burst_window_ms: 2000
  expect_429_after: 10
```

### 5.4 ConfigLoader

```python
class ConfigLoader:
    def load(self, path: str, overrides: dict) -> RunConfig:
        with open(path) as f:
            raw = yaml.safe_load(f)
        raw.update({k: v for k, v in overrides.items() if v is not None})
        return RunConfig(**raw)
```

Validation is delegated to Pydantic — `RunConfig` is a Pydantic model, so invalid configs raise a clear `ValidationError` before any requests are made.

---

## 6. HTML Exporter

### 6.1 Design Constraints

- Single self-contained `.html` file — no external CSS, JS, or font references
- All styles inlined in a `<style>` block in `<head>`
- Findings are rendered as cards, colour-coded by severity
- Reproduction steps are in a `<details>` / `<summary>` collapsible block
- Tested surface is a plain `<table>`
- Must render correctly at 800px–1600px viewport widths

### 6.2 Severity Colour Map

| Severity | Background | Border | Text |
|----------|-----------|--------|------|
| Critical | `#fdf0ee` | `#c0392b` | `#922b21` |
| High | `#fef6ec` | `#e67e22` | `#a04000` |
| Medium | `#eaf4fb` | `#2980b9` | `#1a5276` |
| Low | `#eafaf1` | `#27ae60` | `#1e8449` |
| Info | `#f4f6f6` | `#95a5a6` | `#566573` |

### 6.3 Output Structure

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SecureProbe Report — {target} — {date}</title>
  <style>/* all styles inlined */</style>
</head>
<body>
  <header>          <!-- target URL, date, overall risk rating -->
  <section id="summary">    <!-- findings count by severity -->
  <section id="findings">   <!-- one card per finding -->
  <section id="surface">    <!-- tested endpoints table -->
  <section id="methodology">
  <footer>
</body>
</html>
```

### 6.4 Finding Card Structure

```html
<div class="finding severity-high">
  <div class="finding-header">
    <span class="severity-badge">High</span>
    <h3>{title}</h3>
    <code class="endpoint">{method} {path}</code>
  </div>
  <p class="description">{description}</p>
  <details>
    <summary>Reproduction steps</summary>
    <pre>{reproduction}</pre>
  </details>
  <div class="recommendation">
    <strong>Recommendation</strong>
    <p>{recommendation}</p>
  </div>
</div>
```

---

## 7. Changes to Existing Modules

### 7.1 orchestrator.py

Add `RateLimitTester` to the test pipeline:

```python
TESTERS = [
    MisconfigTester,
    AuthTester,
    DataExposureTester,
    RateLimitTester,     # added in Phase 2
]
```

`RateLimitTester` runs last. It has no dependency on the other testers' results.

### 7.2 result_collector.py

Add `evaluate_threshold()` method as specified in section 4.1. No other changes.

### 7.3 agent.py

Pass `fail_on` from config into `ResultCollector.evaluate_threshold()` and set `RunResult.threshold_breached` accordingly. No structural changes.

---

## 8. Updated Dependencies

New additions to `pyproject.toml`:

```toml
dependencies = [
    # existing Phase 1 deps unchanged
    "httpx>=0.27",
    "anthropic>=0.28",
    "python-jose>=3.3",
    "pydantic>=2.0",
    "reportlab>=4.0",
    "python-dotenv>=1.0",
    "rich>=13.0",
    # Phase 2 additions
    "pyyaml>=6.0",       # YAML config parsing
    "click>=8.1",        # CLI argument handling
]
```

---

## 9. Updated Error Handling

| Failure scenario | Behaviour |
|-----------------|-----------|
| Rate limit test network error | Log warning, skip that endpoint, continue |
| All rate limit targets unreachable | Mark `RateLimitTester` as errored, note in report |
| YAML config file not found | Exit with code 2 and clear error message before any requests |
| YAML config invalid schema | Pydantic `ValidationError` printed, exit code 2 |
| HTML export write failure | Log warning, skip HTML, continue — other formats still written |

---

## 10. Testing

New test file `tests/test_rate_limit.py` covers:

- Auto-detection selects correct endpoints from a sample route list
- Auto-detection correctly excludes unauthenticated GET endpoints
- `_test_endpoint` returns `None` when 429 arrives before threshold
- `_test_endpoint` returns a `no_429` finding when no 429 is received
- `_test_endpoint` returns a `late_429` finding when 429 arrives after threshold
- `evaluate_threshold` returns `False` when `fail_on` is `None`
- `evaluate_threshold` returns `True` when a finding meets the threshold
- `evaluate_threshold` returns `False` when all findings are below the threshold
- CLI exits with code 0 on clean run
- CLI exits with code 1 on threshold breach
- CLI exits with code 2 on agent error

HTML exporter tests (in `tests/test_exporters.py`):

- Output is valid HTML (no unclosed tags)
- All finding severities render the correct CSS class
- File is self-contained — no external resource references
- Reproduction steps are wrapped in `<details>` blocks

---

## 11. Phase 3 Technical Preview

For planning purposes, the two known Phase 3 additions and their infrastructure requirements:

**IDOR testing** — `ResultCollector` will need a `ResourceRegistry` that tracks IDs of objects created by UserA during the run. `IDORTester` will iterate this registry and attempt access as UserB. The account manager lifecycle is unchanged but will need to guarantee both accounts remain active for the full duration of the run.

**Injection testing** — `InjectionTester` will call `LLMProvider.generate_payloads()` (already in the interface) to produce context-aware payloads per endpoint. Response analysis will look for error signatures, anomalous response times, and content differences relative to a baseline. A false positive suppression layer will be needed before this is useful in production — this is the main design challenge for Phase 3.
