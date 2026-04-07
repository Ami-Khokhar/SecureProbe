# SecureProbe — Technical Specification

**Version:** 1.0
**Status:** Draft
**Last Updated:** March 2026

---

## 1. Architecture Overview

SecureProbe is structured as a pipeline of deterministic test modules orchestrated by a central runner, with an LLM provider injected for payload generation and report synthesis.

```
Input Config
    │
    ▼
StaticAnalyzer          ← parses codebase/routes to build endpoint map
    │
    ▼
Orchestrator            ← runs test modules in sequence
    ├── MisconfigTester
    ├── AuthTester
    └── DataExposureTester
    │
    ▼
ResultCollector         ← aggregates raw findings
    │
    ▼
LLMReportWriter         ← synthesises findings into structured report
    │
    ▼
ReportExporter          ← writes Markdown + PDF
```

---

## 2. Project Structure

```
securepro/
├── securepro/
│   ├── __init__.py
│   ├── agent.py                  # Public API entrypoint — agent.run()
│   ├── orchestrator.py           # Test pipeline runner
│   ├── static_analyzer.py        # Codebase + route manifest parser
│   ├── result_collector.py       # Finding aggregation and deduplication
│   │
│   ├── testers/
│   │   ├── __init__.py
│   │   ├── base_tester.py        # Abstract base class for all testers
│   │   ├── misconfig_tester.py
│   │   ├── auth_tester.py
│   │   └── data_exposure_tester.py
│   │
│   ├── llm/
│   │   ├── __init__.py
│   │   ├── base_provider.py      # Abstract LLM provider interface
│   │   ├── claude_provider.py    # Anthropic Claude implementation
│   │   └── report_writer.py      # LLM-powered report synthesis
│   │
│   ├── accounts/
│   │   ├── __init__.py
│   │   └── account_manager.py    # Test account create/cleanup lifecycle
│   │
│   └── exporters/
│       ├── __init__.py
│       ├── markdown_exporter.py
│       └── pdf_exporter.py
│
├── tests/
│   ├── test_misconfig.py
│   ├── test_auth.py
│   └── test_data_exposure.py
│
├── pyproject.toml
├── README.md
└── .env.example
```

---

## 3. Public API

### 3.1 agent.run()

```python
from securepro import agent

results = agent.run({
    "base_url": "https://yourapp.com",
    "routes": [
        {
            "path": "/api/users/:id",
            "method": "GET",
            "auth_required": True,
            "description": "Fetch user by ID"
        }
    ],
    "codebase_path": "./src",           # optional
    "signup_endpoint": "/api/auth/signup",
    "llm_provider": "claude",           # default
    "output_format": ["markdown", "pdf"],
    "output_path": "./reports"
})
```

Returns a `RunResult` object:

### 3.2 RunResult Schema

```python
@dataclass
class RunResult:
    status: Literal["completed", "failed", "partial"]
    findings: list[Finding]
    report_paths: dict[str, str]     # {"markdown": "...", "pdf": "..."}
    tested_endpoints: list[str]
    accounts_cleaned_up: bool
    duration_seconds: float
    error: str | None
```

### 3.3 Finding Schema

```python
@dataclass
class Finding:
    id: str                          # UUID
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    category: str                    # e.g. "broken_auth"
    affected_endpoint: str
    description: str
    reproduction: ReproductionStep
    recommendation: str

@dataclass
class ReproductionStep:
    method: str
    url: str
    headers: dict
    body: dict | None
    expected_result: str
    actual_result: str
```

---

## 4. Module Specifications

### 4.1 StaticAnalyzer

Accepts a codebase path and/or a route list. Produces a normalised `EndpointMap`.

For codebase analysis it performs a best-effort parse — looks for route registration patterns in common frameworks (Next.js API routes, Express, FastAPI). It does not execute code. If it cannot parse a route confidently, it skips it and logs a warning.

```python
@dataclass
class EndpointMap:
    endpoints: list[Endpoint]
    source: Literal["codebase", "routes", "combined"]
    parse_warnings: list[str]
```

### 4.2 AccountManager

Creates and manages two test accounts (UserA, UserB) for the duration of a run. Stores credentials in memory only. Registers a cleanup handler so accounts are deleted even if the run crashes.

```python
class AccountManager:
    def create_accounts(self) -> tuple[TestAccount, TestAccount]
    def cleanup(self) -> bool
```

If account creation fails, auth and data exposure tests are skipped and the report notes this.

### 4.3 BaseTester

All testers inherit from `BaseTester`. All HTTP requests go through `_request()` which enforces a minimum 200ms delay between requests to avoid overwhelming the target.

```python
class BaseTester(ABC):
    def __init__(self, config: RunConfig, accounts: tuple[TestAccount, TestAccount] | None):
        self.http = httpx.Client(timeout=10)
        self.findings: list[Finding] = []

    @abstractmethod
    def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        ...

    def _request(self, method, url, **kwargs) -> httpx.Response:
        # Wraps httpx with logging, error handling, and rate limiting
        ...
```

### 4.4 MisconfigTester

Runs on all endpoints. No auth required. No writes.

- `HEAD` / `OPTIONS` request to inspect response headers
- Check presence and correct value of: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`
- CORS probe — sends request with `Origin: https://evil.com`, checks `Access-Control-Allow-Origin` in response
- Intentionally malformed request to trigger an error — checks if response body contains stack traces, file paths, or framework identifiers
- HTTP redirect check — calls `http://` version of `base_url`, expects a 301/302

### 4.5 AuthTester

Requires test accounts. Read-only on target data.

- Calls each `auth_required: true` endpoint with no token → expects 401/403
- Calls each `auth_required: true` endpoint with an expired token → expects 401
- Calls each `auth_required: true` endpoint with a JWT where `alg` is set to `none` → expects rejection
- Calls login endpoint 20 times in rapid succession → checks for 429 after threshold

Token manipulation is done by decoding the JWT, modifying the header/payload, and re-encoding without a valid signature. No external JWT library needed — base64 manipulation is sufficient.

### 4.6 DataExposureTester

Requires test accounts.

- Calls each endpoint as UserA, inspects response fields against known PII patterns (email addresses, phone numbers, national IDs, full names combined with other PII)
- Intentionally triggers 404 and 500 errors, inspects responses for internal path disclosure
- Checks response headers for `Server`, `X-Powered-By`, or `X-AspNet-Version` disclosing technology stack

### 4.7 LLM Provider Interface

```python
class BaseLLMProvider(ABC):
    @abstractmethod
    def generate_payloads(self, endpoint: Endpoint, test_type: str) -> list[str]:
        ...

    @abstractmethod
    def synthesise_report(
        self,
        findings: list[Finding],
        tested_endpoints: list[str]
    ) -> ReportContent:
        ...
```

The Claude implementation uses `claude-sonnet-4-20250514`. To swap providers, implement `BaseLLMProvider` and pass the class name as `llm_provider` in the config.

---

## 5. Report Structure

| # | Section | Content |
|---|---------|---------|
| 1 | Cover | Agent name, target URL, date, overall risk rating |
| 2 | Executive Summary | Findings count by severity, key risks in plain English |
| 3 | Findings | Ordered by severity — one section per finding with reproduction steps |
| 4 | Tested Surface | Table of endpoints tested with checks applied |
| 5 | Methodology | Brief description of what was and was not tested |
| 6 | Appendix | Raw reproduction steps for all findings |

---

## 6. Configuration and Environment

```bash
# .env.example
ANTHROPIC_API_KEY=sk-ant-...
SECUREPRO_REQUEST_DELAY_MS=200     # min delay between requests (default 200)
SECUREPRO_REQUEST_TIMEOUT_S=10     # per-request timeout (default 10)
SECUREPRO_MAX_RETRIES=2            # retries on network error (default 2)
```

---

## 7. Dependencies

```toml
[project]
name = "securepro"
version = "0.1.0"
requires-python = ">=3.11"

dependencies = [
    "httpx>=0.27",           # HTTP client
    "anthropic>=0.28",       # Claude API
    "python-jose>=3.3",      # JWT decode/manipulation
    "pydantic>=2.0",         # Config and schema validation
    "reportlab>=4.0",        # PDF generation
    "python-dotenv>=1.0",    # Env var loading
    "rich>=13.0",            # Terminal output
]
```

---

## 8. Error Handling

| Failure scenario | Behaviour |
|-----------------|-----------|
| Network error on single request | Log warning, skip that check, continue run |
| Test account creation failure | Skip auth + data exposure tests, note in report |
| LLM API error | Fall back to template-based report, flag in output |
| Account cleanup failure | Flag prominently in report, log details for manual deletion |
| Unhandled exception in a tester | Catch at orchestrator level, mark category as errored, continue |

---

## 9. Security Constraints on the Agent

- Never log or persist test account credentials beyond the run
- Never store LLM API keys anywhere other than env vars
- Never follow redirects to different domains
- Cap maximum requests per run at 500 to prevent accidental DoS
- All test accounts use randomly generated credentials with a `securepro_test_` prefix in the username for easy identification

---

## 10. V2 Technical Considerations

- IDOR testing will require the orchestrator to track resource IDs created by UserA and attempt access as UserB — a resource ID registry needs to be added to `ResultCollector`
- CI/CD integration will require a non-zero exit code when findings exceed a configurable severity threshold
- Injection testing payloads will be significantly expanded — the LLM provider interface already supports this via `generate_payloads()`
