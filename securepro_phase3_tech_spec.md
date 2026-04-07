# SecureProbe — Technical Specification
## Phase 3

**Version:** 3.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 2 (v2.0) complete and stable

---

## 1. What Changes from Phase 2

Phase 3 adds two new testers and the infrastructure they depend on. All Phase 1 and Phase 2 modules are unchanged except `orchestrator.py` (registers the two new testers) and `result_collector.py` (gains `ResourceRegistry`).

New files:

- `testers/idor_tester.py`
- `testers/injection_tester.py`
- `result_collector.py` — `ResourceRegistry` added
- `llm/payload_validator.py` — blocklist enforcement before dispatch
- `tests/test_idor.py`
- `tests/test_injection.py`

---

## 2. Updated Project Structure

```
securepro/
├── securepro/
│   ├── __init__.py
│   ├── agent.py
│   ├── orchestrator.py              # modified — registers IDORTester, InjectionTester
│   ├── static_analyzer.py
│   ├── result_collector.py          # modified — adds ResourceRegistry
│   ├── cli.py
│   ├── config_loader.py
│   │
│   ├── testers/
│   │   ├── base_tester.py
│   │   ├── misconfig_tester.py
│   │   ├── auth_tester.py
│   │   ├── data_exposure_tester.py
│   │   ├── rate_limit_tester.py
│   │   ├── idor_tester.py           # new
│   │   └── injection_tester.py      # new
│   │
│   ├── llm/
│   │   ├── base_provider.py
│   │   ├── claude_provider.py
│   │   ├── report_writer.py
│   │   └── payload_validator.py     # new
│   │
│   ├── accounts/
│   │   └── account_manager.py
│   │
│   └── exporters/
│       ├── markdown_exporter.py
│       ├── pdf_exporter.py
│       └── html_exporter.py
│
├── templates/
│   └── securepro_github_actions.yml
│
├── tests/
│   ├── test_misconfig.py
│   ├── test_auth.py
│   ├── test_data_exposure.py
│   ├── test_rate_limit.py
│   ├── test_idor.py                 # new
│   └── test_injection.py           # new
│
├── pyproject.toml
├── README.md
├── securepro.yml.example
└── .env.example
```

---

## 3. ResourceRegistry

Added to `result_collector.py`. Tracks every resource the agent creates during a run so it can be cleaned up afterward and used by `IDORTester`.

```python
@dataclass
class TrackedResource:
    resource_id: str
    create_endpoint: str
    read_endpoint: str
    update_endpoint: str | None
    delete_endpoint: str | None
    created_by: Literal["user_a", "user_b"]
    deleted: bool = False

class ResourceRegistry:
    def __init__(self):
        self._resources: list[TrackedResource] = []

    def register(self, resource: TrackedResource) -> None:
        self._resources.append(resource)

    def get_by_owner(self, owner: Literal["user_a", "user_b"]) -> list[TrackedResource]:
        return [r for r in self._resources if r.created_by == owner]

    def mark_deleted(self, resource_id: str) -> None:
        for r in self._resources:
            if r.resource_id == resource_id:
                r.deleted = True

    def undeleted(self) -> list[TrackedResource]:
        return [r for r in self._resources if not r.deleted]
```

`ResourceRegistry` is instantiated once per run by `Orchestrator` and passed to both `IDORTester` and the cleanup handler in `AccountManager`.

---

## 4. IDORTester

### 4.1 Overview

`IDORTester` operates in two sequential stages within a single `run()` call:

- **Stage 1 — Resource creation:** Creates resources as UserA on each target endpoint. Registers each created resource (with its ID) in `ResourceRegistry`.
- **Stage 2 — Cross-user access:** Attempts to read, update, and delete each UserA resource using UserB's credentials. Records findings for any operation that succeeds or returns an unexpected response.

### 4.2 Auto-detection Logic

```python
# Path parameter patterns that indicate a resource endpoint
RESOURCE_PARAM_PATTERNS = [
    r"/:[a-zA-Z_]*id",        # /:id, /:userId, /:postId
    r"/\{[a-zA-Z_]*id\}",     # /{id}, /{userId}
    r"/\[[a-zA-Z_]*id\]",     # /[id] (Next.js dynamic routes)
]

def _is_resource_endpoint(self, endpoint: Endpoint) -> bool:
    return any(re.search(p, endpoint.path) for p in RESOURCE_PARAM_PATTERNS)
```

Auto-detected endpoints are grouped into resource families by their base path. For example, `POST /api/posts`, `GET /api/posts/:id`, `PUT /api/posts/:id`, and `DELETE /api/posts/:id` are grouped as a single `posts` resource family.

Grouping logic:

```python
def _group_into_families(self, endpoints: list[Endpoint]) -> list[ResourceFamily]:
    families: dict[str, ResourceFamily] = {}
    for ep in endpoints:
        base = re.sub(r"(/:[^/]+|\{[^/]+\}|\[[^\]]+\])", "", ep.path).rstrip("/")
        if base not in families:
            families[base] = ResourceFamily(base_path=base)
        families[base].add(ep)
    return list(families.values())
```

### 4.3 Resource Creation

For each resource family, `IDORTester` calls the `POST` endpoint as UserA with a minimal placeholder body. The response is expected to return the created resource's ID in the body.

ID extraction strategy — tries in order:

1. Response body field named `id`, `_id`, or `uuid`
2. `Location` response header (e.g. `/api/posts/123` → extracts `123`)
3. If neither is found, logs a warning and skips this family

```python
def _extract_id(self, response: httpx.Response) -> str | None:
    # Try body first
    try:
        body = response.json()
        for field in ["id", "_id", "uuid"]:
            if field in body:
                return str(body[field])
    except Exception:
        pass
    # Try Location header
    location = response.headers.get("location", "")
    if location:
        parts = location.rstrip("/").split("/")
        if parts:
            return parts[-1]
    return None
```

### 4.4 Cross-user Access Attempts

For each registered UserA resource, `IDORTester` makes the following requests as UserB:

```python
CROSS_USER_OPERATIONS = [
    ("read",   lambda ep, rid: (ep.method, ep.path.replace_param(rid))),
    ("update", lambda ep, rid: ("PUT",    ep.path.replace_param(rid))),
    ("delete", lambda ep, rid: ("DELETE", ep.path.replace_param(rid))),
]
```

Response evaluation:

```python
def _evaluate_response(
    self,
    operation: str,
    response: httpx.Response,
    baseline_status: int
) -> Finding | None:

    if response.status_code in (403, 404):
        return None   # correct behaviour

    if response.status_code == 401:
        return None   # agent sent the token incorrectly — not a finding

    severity_map = {
        "read":   "high",
        "update": "critical",
        "delete": "critical",
    }

    if response.status_code != baseline_status:
        # Unexpected status — lower severity
        return Finding(severity="medium", ...)

    return Finding(severity=severity_map[operation], ...)
```

### 4.5 Cleanup

After Stage 2, `IDORTester` calls `DELETE` as UserA on every registered resource. Resources that cannot be deleted are marked in `ResourceRegistry` and flagged in the report.

---

## 5. InjectionTester

### 5.1 Overview

`InjectionTester` tests all input-bearing endpoints for SQL injection, reflected XSS, stored XSS, and command injection. For each endpoint it:

1. Sends a clean baseline request and records status code and response time
2. Requests payloads from the LLM provider for each injection type
3. Validates every payload through `PayloadValidator` before sending
4. Sends each payload and evaluates the response for content signals
5. For any content signal, sends the same payload three more times to check for a corroborating timing signal
6. Raises a finding only when both signals are present; logs `Info` for content signal alone

### 5.2 Input-bearing Endpoint Detection

An endpoint is considered input-bearing if it meets any of these criteria:

- HTTP method is `POST`, `PUT`, or `PATCH`
- HTTP method is `GET` and the path contains a query parameter placeholder (from route description or static analysis)
- HTTP method is `GET` and the path contains a path parameter

`GET` endpoints with no parameters are skipped entirely.

### 5.3 Baseline Measurement

```python
@dataclass
class Baseline:
    status_code: int
    avg_response_time_ms: float   # average of 3 clean requests
    body_length: int

def _measure_baseline(self, endpoint: Endpoint) -> Baseline:
    times = []
    status = None
    length = 0
    for _ in range(3):
        r = self._request(endpoint.method, self._build_url(endpoint))
        times.append(r.elapsed.total_seconds() * 1000)
        status = r.status_code
        length = len(r.content)
    return Baseline(
        status_code=status,
        avg_response_time_ms=sum(times) / len(times),
        body_length=length
    )
```

### 5.4 Payload Generation

Payloads are requested from the LLM provider via `generate_payloads()`, which already exists in the `BaseLLMProvider` interface from Phase 1.

LLM system prompt (simplified):

```
You are a security testing assistant. Given an API endpoint, generate up to
{max_payloads} test payloads for {injection_type} injection testing.

Rules:
- Payloads must be non-destructive. No DROP, DELETE, TRUNCATE, or UPDATE SQL.
- No payloads that read system files or make outbound network requests.
- XSS payloads must use inert markers only (<img src=x>), not executable scripts.
- Command injection payloads must use sleep/ping timing probes only.
- Return a JSON array of strings. No explanation, no preamble.

Endpoint: {method} {path}
Parameters: {param_names}
Injection type: {injection_type}
```

Each injection type is requested separately, giving the LLM full context about what it is optimising for.

### 5.5 PayloadValidator

All payloads pass through `PayloadValidator` before dispatch. Any payload that matches a blocklist pattern is dropped and logged.

```python
BLOCKLIST_PATTERNS = [
    # SQL destructive
    r"\bDROP\b", r"\bDELETE\b", r"\bTRUNCATE\b",
    r"\bUPDATE\s+\w+\s+SET\b",
    # File read
    r"/etc/passwd", r"/etc/shadow", r"C:\\Windows",
    # Outbound
    r"curl\s", r"wget\s", r"http[s]?://(?!127\.0\.0\.1|localhost)",
    # Executable XSS
    r"<script", r"javascript:",
    # Shell destructive
    r"\brm\s+-rf\b", r"\brmdir\b", r"\bmkfs\b",
]

class PayloadValidator:
    def is_safe(self, payload: str) -> bool:
        for pattern in BLOCKLIST_PATTERNS:
            if re.search(pattern, payload, re.IGNORECASE):
                return False
        return True

    def filter(self, payloads: list[str]) -> tuple[list[str], list[str]]:
        safe, blocked = [], []
        for p in payloads:
            (safe if self.is_safe(p) else blocked).append(p)
        return safe, blocked
```

Blocked payloads are logged at `WARNING` level. If more than 30% of generated payloads for an endpoint are blocked, the run logs an `ERROR` and skips that endpoint — this indicates the LLM is generating unsafe payloads despite the system prompt, and the finding would not be trustworthy.

### 5.6 Content Signal Detection

```python
# SQL injection error fingerprints
SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"unclosed quotation mark",
    r"pg_query\(\)",
    r"sqlite3\.operationalerror",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"odbc sql server driver",
]

# XSS reflection check
def _xss_reflected(self, payload: str, response: httpx.Response) -> bool:
    # Check for unescaped payload in response body
    return payload in response.text

# XSS partial encoding check
def _xss_partial(self, payload: str, response: httpx.Response) -> bool:
    # < was not escaped but other characters were
    return "<" in response.text and "&lt;" not in response.text

# Command injection — no content signal, timing only
# (handled in corroborating signal section)
```

### 5.7 Corroborating Signal Detection

```python
def _has_timing_anomaly(
    self,
    endpoint: Endpoint,
    payload: str,
    baseline: Baseline,
    probe_count: int,
    threshold_multiplier: float
) -> bool:
    times = []
    for _ in range(probe_count):
        r = self._request(endpoint.method, self._build_url(endpoint), payload=payload)
        times.append(r.elapsed.total_seconds() * 1000)

    # All probes must exceed threshold — not just one
    threshold = baseline.avg_response_time_ms * threshold_multiplier
    return all(t > threshold for t in times)

def _has_status_anomaly(
    self,
    response: httpx.Response,
    baseline: Baseline
) -> bool:
    return response.status_code != baseline.status_code
```

### 5.8 Finding Elevation Logic

```python
def _evaluate(
    self,
    injection_type: str,
    payload: str,
    response: httpx.Response,
    baseline: Baseline,
) -> Literal["critical", "high", "medium", "low", "info", None]:

    content_signal = self._detect_content_signal(injection_type, payload, response)
    if not content_signal:
        return None

    corroborating = (
        self._has_timing_anomaly(...) or
        self._has_status_anomaly(response, baseline)
    )

    if not corroborating:
        return "info"   # content signal only — log for review, not a real finding

    # Both signals present — determine severity
    severity_map = {
        "sql":     "critical",
        "xss":     "high",
        "stored_xss": "high",
        "cmd":     "high",
    }
    return severity_map.get(injection_type, "medium")
```

### 5.9 Stored XSS Flow

Stored XSS requires a two-step probe and is only attempted on endpoints where static analysis or the route description indicates a user-displayable field:

```python
def _test_stored_xss(self, write_ep: Endpoint, read_ep: Endpoint) -> Finding | None:
    payload = '<img src=x id="securepro-xss-probe">'

    # Step 1 — write payload
    write_r = self._request(write_ep.method, self._build_url(write_ep), payload=payload)
    if write_r.status_code not in (200, 201):
        return None   # write failed — skip

    # Extract resource ID if created
    resource_id = self._extract_id(write_r)

    # Step 2 — read back and check
    read_url = self._build_url(read_ep, resource_id)
    read_r = self._request("GET", read_url, auth=self.accounts.user_b)

    if payload in read_r.text:
        return Finding(severity="high", ...)

    return None
```

---

## 6. Changes to Existing Modules

### 6.1 orchestrator.py

```python
TESTERS = [
    MisconfigTester,
    AuthTester,
    DataExposureTester,
    RateLimitTester,
    IDORTester,          # Phase 3 — runs before InjectionTester
    InjectionTester,     # Phase 3 — runs last
]
```

`IDORTester` runs before `InjectionTester` because it creates resources the injection tester may also probe. Running them in this order avoids duplicate resource creation.

### 6.2 result_collector.py

`ResourceRegistry` is added as a standalone class in this file. `ResultCollector` gains a `registry` attribute:

```python
class ResultCollector:
    def __init__(self):
        self.findings: list[Finding] = []
        self.registry = ResourceRegistry()   # new
```

`Orchestrator` passes `collector.registry` to `IDORTester` at instantiation.

---

## 7. Updated Dependencies

No new dependencies are required for Phase 3. All functionality uses the existing stack:

- `httpx` — HTTP requests
- `anthropic` — payload generation via LLM
- `re` — pattern matching for content signals and blocklist
- `pydantic` — config validation for new `idor` and `injection` config blocks

---

## 8. Error Handling

| Failure scenario | Behaviour |
|-----------------|-----------|
| Resource creation fails for a family | Skip that family, log warning, note in report |
| ID extraction fails after resource creation | Skip that family, attempt deletion of unknown resource via same endpoint, log |
| Resource deletion fails after IDOR test | Mark in `ResourceRegistry.undeleted()`, flag in report with endpoint + ID |
| LLM returns zero valid payloads after blocklist filtering | Skip injection test for that endpoint, log warning |
| More than 30% of payloads blocked | Skip endpoint entirely, log error |
| All timing probes fail (network timeout) | Discard timing signal, content signal alone → Info only |
| Stored XSS write succeeds but read fails | Log warning, attempt cleanup of written resource, skip finding |

---

## 9. Testing

### test_idor.py

- Auto-detection correctly identifies resource families from a sample route list
- Auto-detection correctly skips endpoints with no path parameters
- ID extraction works for body `id` field, body `_id` field, and `Location` header
- Cross-user read returns High finding when UserB receives 200
- Cross-user update returns Critical finding when UserB receives 200
- Cross-user delete returns Critical finding when UserB receives 200
- Returns None (no finding) when server correctly returns 403
- Returns None (no finding) when server correctly returns 404
- Cleanup deletes all registered resources after run

### test_injection.py

- `PayloadValidator.is_safe()` correctly blocks each pattern in the blocklist
- `PayloadValidator.is_safe()` correctly passes safe payloads
- `_evaluate()` returns `None` when no content signal is detected
- `_evaluate()` returns `"info"` when content signal is present but no corroborating signal
- `_evaluate()` returns correct severity when both signals are present
- `_xss_reflected()` returns `True` when payload appears unescaped in response
- `_xss_reflected()` returns `False` when payload is properly HTML-encoded
- `_has_timing_anomaly()` returns `True` only when all probes exceed threshold
- `_has_timing_anomaly()` returns `False` when only one of three probes exceeds threshold
- Stored XSS probe skips endpoint when write returns non-2xx
- Stored XSS probe raises High finding when payload appears unescaped in read response
- If >30% of payloads are blocked, endpoint is skipped and logged

---

## 10. Run Order and Timing

Full Phase 3 run order:

| Order | Tester | Typical duration (30 routes) |
|-------|--------|------------------------------|
| 1 | MisconfigTester | ~15s |
| 2 | AuthTester | ~30s |
| 3 | DataExposureTester | ~20s |
| 4 | RateLimitTester | ~30s |
| 5 | IDORTester | ~60s |
| 6 | InjectionTester | ~180s |
| — | Report generation | ~20s |
| **Total** | | **~6–8 minutes** |

`InjectionTester` is the dominant cost because of the repeated timing probes (3 probes per content signal hit). The `max_payloads_per_endpoint` config option is the primary lever for controlling run time — reducing it from 20 to 10 cuts injection test time roughly in half at the cost of coverage.
