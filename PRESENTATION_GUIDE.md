# SecureProbe: Technical Product Presentation
## Complete 2-3 Hour Walkthrough + Pre-Emptive Q&A

**Last Updated:** March 23, 2026
**Target Audience:** Technical stakeholders, product team, investors, security engineers

---

## PART 1: EXECUTIVE OVERVIEW (10 minutes)

### What is SecureProbe?

**SecureProbe** is a Python-based, AI-augmented security testing agent that autonomously audits REST web APIs for common vulnerabilities. Think of it as a **self-service security scanner** that developers can run against their own apps before launch — no need to hire an external pentester.

**In one sentence:** A programmable, LLM-powered security testing agent that runs deterministically on your API and produces actionable findings reports.

### Who Is It For?

- **Primary:** Solo developers and small engineering teams (5-50 engineers)
- **Secondary:** Early-stage startups wanting security confidence without a dedicated security team
- **Tertiary:** Organizations doing pre-launch security hardening

### Why Does It Exist?

Current security tools fall into two broken categories:
1. **Enterprise scanners** — expensive, complex to configure, require security experts
2. **Naive fuzzers** — throw static payloads without understanding your API

SecureProbe fills the gap: **lightweight, programmer-friendly, context-aware, and free/open**.

### Key Promise

A developer calls one function and gets back a structured report with:
- All discovered vulnerabilities with severity ratings
- Exact reproduction steps for each finding
- Remediation advice tailored to the vulnerability

---

## PART 2: THE 10-STEP WORKFLOW (45 minutes)

### Step 1: **Configuration Input**
The user provides a YAML config or Python dict with:
- `base_url` (or `targets` for multi-target) — the API to test
- `routes` — optional list of endpoints to test
- `codebase_path` — optional path to source code for deeper analysis
- `signup_endpoint` — where to create test accounts
- `fail_on` — which severity level should fail the run (critical/high/medium/low/none)
- Test account prefix and rate-limiting parameters

```yaml
base_url: https://api.example.com
signup_endpoint: /api/auth/signup
codebase_path: ./src
fail_on: high
rate_limit:
  enabled: true
  requests_per_second: 5
injection:
  enabled: true
  max_payloads_per_endpoint: 20
```

**Why this matters:** Configuration is deterministic — same config = same test result every time. No randomness, no flakiness.

---

### Step 2: **Static Analysis**
The `StaticAnalyzer` module parses the codebase and/or route manifest to build an `EndpointMap` — a normalised list of all testable endpoints with metadata.

**What it does:**
- Scans the codebase for route registration patterns (Express, FastAPI, Next.js, Django)
- Extracts route paths, HTTP methods, and auth requirements
- Merges user-provided routes with discovered routes
- Outputs a deduplicated `EndpointMap` with source attribution

**Example output:**
```python
EndpointMap(
    endpoints=[
        Endpoint(path="/api/users/:id", method="GET", auth_required=True),
        Endpoint(path="/api/users", method="POST", auth_required=False),
        Endpoint(path="/api/auth/login", method="POST", auth_required=False),
        ...
    ],
    source="combined",  # codebase + user routes
    parse_warnings=[]
)
```

**Why this matters:** The agent knows what to test without you having to manually list every route. It's smart enough to handle framework variations.

---

### Step 3: **Test Account Creation**
The `AccountManager` creates two test accounts (UserA, UserB) using the `signup_endpoint`.

**What it does:**
- Makes HTTP POST to signup with randomly generated credentials
- Usernames prefixed with `securepro_test_` for easy identification
- Stores credentials in memory only (never persisted to disk or logs)
- Returns `TestAccount` objects with auth tokens

**Example:**
```python
userA = TestAccount(
    username="securepro_test_user_a_xyz123",
    password="[random]",
    auth_token="eyJhbGc..."
)
userB = TestAccount(
    username="securepro_test_user_b_xyz456",
    password="[random]",
    auth_token="eyJhbGc..."
)
```

**Why this matters:**
- Many vulnerabilities require authenticated access to discover
- Having two accounts lets us test cross-user access (IDOR)
- Automatic cleanup prevents test data pollution in production

---

### Step 4: **MisconfigTester Runs** (No Auth Required)
First tester to run — no authentication needed, no writes to the API.

**Tests include:**
- **Security Headers:** CSP, X-Frame-Options, HSTS, X-Content-Type-Options, Referrer-Policy
- **CORS Policy:** Sends `Origin: https://evil.com` to check if response includes `Access-Control-Allow-Origin: *`
- **HTTP→HTTPS Redirect:** Calls `http://` version, expects 301/302
- **Error Verbosity:** Intentionally triggers 404/500 errors, scans response for stack traces, file paths, framework identifiers
- **Server Fingerprinting:** Checks headers for `Server`, `X-Powered-By`, `X-AspNet-Version`

**Example finding:**
```
Title: Missing Content-Security-Policy Header
Severity: Medium
Endpoint: GET /api/users
Description: Response does not include CSP header, allowing inline script execution
Recommendation: Add CSP: default-src 'self' to response headers
```

**Why this matters:** These are low-hanging fruit — easy to fix, critical to address. Done first because they need no auth.

---

### Step 5: **AuthTester Runs** (Auth Required, Read-Only)
Uses the test accounts created in Step 3.

**Tests include:**
- **No Token:** Call authenticated endpoint with no auth header → expect 401/403
- **Expired Token:** Manipulate JWT to set `exp` to past date → expect rejection
- **Algorithm None:** Set JWT `alg` to `none` → expect rejection
- **Tampered Signature:** Decode JWT, modify payload, re-encode without valid signature → expect rejection
- **Rate Limiting on Login:** Hammer the login endpoint 20 times rapidly → expect 429 after threshold

**Example finding:**
```
Title: Expired Token Accepted
Severity: High
Endpoint: GET /api/profile
Description: Server accepts JWT tokens past expiration date
Reproduction: Set JWT exp claim to 2020-01-01 and send request
Recommendation: Validate exp claim server-side before processing request
```

**Why this matters:** Broken auth is one of the OWASP Top 10. This catches common JWT misconfigurations.

---

### Step 6: **DataExposureTester Runs** (Auth Required, Read-Only)
Uses test accounts to check what data is leaked in responses.

**Tests include:**
- **PII Detection:** Scans response fields for email, phone, SSN, full names, birth dates
- **Mass Assignment:** Checks if responses include fields the endpoint shouldn't return (e.g., admin flag in user profile)
- **Error Message Leakage:** Triggers errors and scans for internal file paths, SQL error details
- **Stack Traces:** Checks error responses for Python/Node/Java stack frames

**Example finding:**
```
Title: PII Exposed in User Endpoint
Severity: Medium
Endpoint: GET /api/users/:id
Description: Response includes user's full social security number
Affected Field: ssn
Recommendation: Remove sensitive fields from API response; move to admin-only endpoint if needed
```

**Why this matters:** Data exposure is invisible to normal testing but affects real users.

---

### Step 7: **RateLimitTester Runs** (Optional, Auth Required)
Tests whether rate limiting is properly enforced.

**Tests include:**
- **Burst Testing:** Sends N requests in rapid succession (configurable N)
- **Sliding Window:** Tests whether limits reset properly
- **Per-User Limits:** Verifies each user has separate rate limits

**Example finding:**
```
Title: Missing Rate Limiting
Severity: Medium
Endpoint: POST /api/auth/login
Description: Endpoint accepts unlimited login attempts with no rate limit
Recommendation: Implement rate limiting: max 5 attempts per IP per minute
```

**Why this matters:** Prevents brute force and DoS attacks.

---

### Step 8: **IDORTester Runs** (Auth Required, Controlled Writes)
Tests for Insecure Direct Object Reference vulnerabilities.

**What it does:**
- Creates a resource (e.g., a document) as UserA
- Stores the resource ID in a `ResourceRegistry`
- Tries to access/modify the resource as UserB
- If UserB can access UserA's data → IDOR finding

**Example finding:**
```
Title: IDOR: User Can Access Other Users' Documents
Severity: Critical
Endpoint: GET /api/documents/:id
Description: UserB can fetch documents belonging to UserA by guessing document IDs
Reproduction: Create doc as UserA (id=100), access as UserB with /api/documents/100
Recommendation: Verify resource ownership before returning data
```

**Why this matters:** IDOR is critical — direct path to data theft.

---

### Step 9: **InjectionTester Runs** (Auth Required, Controlled Writes)
Tests for SQL injection, XSS, and command injection.

**Three detection strategies:**

1. **Error-Based**: Send payloads, look for SQL/command error messages in response
2. **Timing-Based**: Send payloads with intentional delays, measure response time
3. **Blind Boolean**: Send true/false conditions, compare response differences (no errors needed)

**Example payloads:**
```
SQL Injection:
  ' OR '1'='1
  1; DROP TABLE users; --
  ' AND SLEEP(5) --

XSS:
  <img src=x onerror=alert('xss')>
  "><script>alert(1)</script>

Command Injection:
  ; ls -la
  | cat /etc/passwd
```

**LLM enhancement:** Claude generates context-aware payloads based on endpoint purpose:
- For a search endpoint: payloads targeting SQL injection in WHERE clause
- For a name field: payloads targeting stored XSS in display

**Example finding:**
```
Title: SQL Injection in Search Endpoint
Severity: Critical
Endpoint: GET /api/products?search=
Description: Search parameter is vulnerable to SQL injection
Reproduction: GET /api/products?search=' OR '1'='1
Expected: Only matching products
Actual: All products returned (auth bypass)
Recommendation: Use parameterised queries
```

**Why this matters:** SQL injection is critical — direct database access.

---

### Step 10: **Result Collection & Report Generation** (30 minutes)
The `ResultCollector` aggregates all findings and the `LLMReportWriter` synthesises them into a human-readable report.

**What happens:**
1. Deduplication — same finding from multiple endpoints listed once
2. UUID assignment — each finding gets a unique ID
3. Severity sorting — critical > high > medium > low > info
4. Threshold evaluation — does `fail_on` threshold match any finding?
5. Resource cleanup — `AccountManager` deletes test accounts
6. Report synthesis — Claude LLM writes structured report

**Report sections:**
- **Cover Page** — Target, date, overall risk rating
- **Executive Summary** — Findings count by severity, key risks in plain language
- **Findings** — Ordered by severity, with reproduction steps and remediation advice
- **Tested Surface** — Table of all endpoints tested
- **Appendix** — Raw HTTP requests/responses for reproduction

**Output formats:**
- Markdown (human-readable)
- PDF (email-friendly)
- HTML (self-contained, shareable)

**Example output:**
```
$ python -m securepro --config securepro.yml

✓ Found 30 endpoints
✓ Created test accounts
✓ Running 6 testers...
  ├─ MisconfigTester: 4 findings
  ├─ AuthTester: 2 findings
  ├─ DataExposureTester: 1 finding
  ├─ RateLimitTester: 0 findings
  ├─ IDORTester: 2 findings
  └─ InjectionTester: 5 findings
✓ Deleted test accounts
✓ Report written to: reports/securepro_report_20260323_160631.pdf

Exit code: 1 (threshold breached — 1 critical finding)
```

---

## PART 3: AGENT CHAINING ARCHITECTURE (30 minutes)

### What Is an "Agent" Here?

Each tester is a **mini-agent** that:
1. Takes an `EndpointMap` as input
2. Runs deterministic tests (no randomness)
3. Produces findings
4. Reports success/failure

**They are NOT language model agents** — they don't make autonomous decisions. They're deterministic, rule-based test runners.

### The Orchestration Chain

```
Input Config
    ↓
StaticAnalyzer (parse codebase → EndpointMap)
    ↓
AccountManager (create test accounts)
    ↓
[TESTER CHAIN — Sequential]
├── MisconfigTester (runs first, no auth needed)
├── AuthTester (needs accounts from step above)
├── DataExposureTester (needs accounts)
├── RateLimitTester (optional, needs accounts)
├── IDORTester (needs ResourceRegistry from prior testers)
└── InjectionTester (needs PayloadValidator)
    ↓
ResultCollector (dedup, sort, dedupe, evaluate threshold)
    ↓
LLMReportWriter (Claude synthesises findings into report)
    ↓
Exporter (Markdown, PDF, HTML)
    ↓
Notifier (optional: Slack, webhook)
    ↓
AccountManager (cleanup)
    ↓
RunResult
```

### Why Sequential, Not Parallel?

**Reasons:**
1. **Rate limiting** — We enforce 200ms minimum delay between requests. Parallel requests would need complex locking.
2. **Resource tracking** — IDORTester needs resource IDs created by prior testers. Can't parallelize the dependency chain.
3. **Stability** — Sequential runs are predictable. Parallel runs add flakiness, especially against small staging servers.
4. **Injection safety** — We don't want to DoS the target. Sequential with delays is safer.

### Where the LLM Fits In

The LLM (Claude Sonnet) is used in **two non-orchestration places**:

1. **Payload Generation** (InjectionTester)
   - Input: Endpoint path, method, parameter names, description
   - Output: List of context-aware injection payloads
   - Purpose: Generate payloads tailored to what the endpoint does (e.g., different payloads for a search endpoint vs a file upload endpoint)

2. **Report Synthesis** (LLMReportWriter)
   - Input: Raw findings list, tested endpoints, test results
   - Output: Human-readable report with remediation advice
   - Purpose: Turn technical findings into business language

**Critical:** The LLM is NOT used to decide which tests to run, how to interpret responses, or whether something is a vulnerability. Those are all hardcoded Python rules.

### Failure Handling in the Chain

If any step fails, the run **continues** (partial success), not stops:

| Step | Failure | Behaviour |
|------|---------|-----------|
| StaticAnalyzer | Can't parse codebase | Use user-provided routes only; log warning |
| AccountManager | Can't create accounts | Skip auth/data exposure/IDOR/injection tests; note in report |
| MisconfigTester | Network error on one endpoint | Skip that endpoint, continue with others |
| AuthTester | Network error | Log and continue; findings so far stand |
| InjectionTester | LLM API timeout | Fall back to hardcoded payloads; continue |
| ResultCollector | Threshold evaluation | Still produces report; exit code reflects status |
| Exporter | PDF generation fails | Write Markdown only; flag failure in report |

**Exit codes:**
- `0` — Clean run, no findings above threshold
- `1` — Run succeeded, but `threshold_breached` is true
- `2` — Run errored (crashed)

---

## PART 4: COMPONENT DEEP DIVES (40 minutes)

### Component 1: StaticAnalyzer

**Purpose:** Build an `EndpointMap` by parsing codebase or route manifest.

**How it works:**
1. Scans source files for route registration patterns
2. Uses regex to find patterns like:
   - Express: `router.get('/path', handler)`
   - FastAPI: `@app.get('/path')`
   - Next.js: `export async function GET(req)`
3. Extracts path, method, infers auth requirement from middleware context
4. Merges with user-provided routes, deduplicates

**Limitations:**
- Can't execute code, so it's best-effort parsing
- Misses dynamically generated routes
- May miss routes behind middleware it doesn't recognize

**Fallback:** If parsing fails, user can provide routes manually.

---

### Component 2: AccountManager

**Purpose:** Create and manage test accounts for the duration of a run.

**Key design:**
- Credentials stored in memory only (never persisted)
- Automatic cleanup on run completion or crash
- Uses a `securepro_test_` username prefix for easy identification
- Supports custom signup endpoint configuration

**Lifecycle:**
```
agent.run()
  ↓
  AccountManager.create_accounts()
    → POST /api/auth/signup (UserA)
    → POST /api/auth/signup (UserB)
    → Extract tokens from response
    → Store in memory
  ↓
  [Testers run with accounts]
  ↓
  AccountManager.cleanup()
    → DELETE /api/users/{userA_id}
    → DELETE /api/users/{userB_id}
    → Confirm deletion
```

**Failure modes:**
- Signup endpoint unreachable → Skip auth-dependent tests
- Cleanup fails → Flag in report, advise manual deletion

---

### Component 3: BaseTester (Parent Class)

All testers inherit from `BaseTester`, which provides:

```python
class BaseTester(ABC):
    def __init__(self, config, accounts):
        self.http = httpx.Client(timeout=10)
        self.findings = []

    @abstractmethod
    def run(self, endpoints) -> list[Finding]:
        """Subclasses implement this"""
        pass

    def _request(self, method, url, **kwargs) -> httpx.Response:
        """Enforces 200ms delay, logging, retry logic"""
        time.sleep(0.2)  # Rate limit
        try:
            return self.http.request(method, url, **kwargs)
        except Exception as e:
            self.logger.warning(f"Request failed: {e}")
            # Retry once, then fail gracefully
            return None
```

**Key features:**
- **Rate limiting:** 200ms minimum delay between requests (configurable)
- **Timeout:** 10 seconds per request
- **Error handling:** Graceful failures, no crashes
- **Logging:** Every request logged for debugging

---

### Component 4: Result Deduplication & Severity Sorting

The `ResultCollector` processes raw findings:

**Deduplication logic:**
- If two testers report the same vulnerability on the same endpoint, keep one
- UUID assigned to each unique finding
- Attribution recorded (which tester found it)

**Severity order:**
```python
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
```

**Threshold evaluation:**
```python
fail_on = "high"
findings = [
    Finding(severity="critical"),  # ← This one triggers threshold
    Finding(severity="low")
]
threshold_breached = any(
    SEVERITY_ORDER.index(f.severity) <= SEVERITY_ORDER.index("high")
    for f in findings
)
# threshold_breached = True
# exit code = 1
```

---

### Component 5: LLM Provider Interface

**Abstract interface:**
```python
class BaseLLMProvider(ABC):
    def generate_payloads(self, endpoint, test_type) -> list[str]:
        """Generate injection payloads for an endpoint"""

    def synthesise_report(self, findings, tested_endpoints) -> ReportContent:
        """Turn findings into a human-readable report"""
```

**Claude implementation:**
- Uses `claude-sonnet-4-20250514`
- System prompt: "You are a security testing expert. Generate payloads tailored to the endpoint's purpose."
- Caches payloads to avoid re-generating for similar endpoints

**Why pluggable?**
- Different organizations may have different LLMs (GPT-4, Llama, etc.)
- Different compliance requirements (EU users → local LLM)
- Future: specialized LLMs for specific vulnerability types

---

### Component 6: ReportWriter

**Input:** Raw findings list
**Output:** Structured report with sections

**Process:**
1. Deduplicates findings across all testers
2. Groups by severity
3. For each finding, calls Claude to write:
   - Business-friendly description
   - Step-by-step reproduction
   - Concrete remediation advice
4. Builds report sections (executive summary, detailed findings, appendix)

**Example prompt to Claude:**
```
Finding: SQL Injection in /api/products?search=
Details: Endpoint executes user input in SQL query without parameterisation

Please write a human-readable description of this vulnerability:
- What is the risk?
- How would an attacker exploit it?
- What is the remediation?
```

**Output:**
```
## SQL Injection in Product Search

### Risk
An attacker can execute arbitrary SQL commands on the database, potentially reading,
modifying, or deleting data.

### Exploitation
An attacker sends: GET /api/products?search=' OR '1'='1
Instead of returning matching products, the server returns ALL products.

### Remediation
Use parameterised queries (prepared statements):
  # Bad
  query = f"SELECT * FROM products WHERE name LIKE '{search}'"

  # Good
  query = "SELECT * FROM products WHERE name LIKE ?"
  cursor.execute(query, (search,))
```

---

### Component 7: PayloadValidator

Ensures injection payloads don't do anything destructive:

```python
class PayloadValidator:
    BLOCKLIST = [
        "DROP TABLE",
        "DELETE FROM",
        "TRUNCATE",
        "EXEC",
        "rm -rf",
        "sudo",
        ":(){:|:&};:",  # Fork bomb
    ]

    def validate(self, payload: str) -> bool:
        for blocked in BLOCKLIST:
            if blocked.lower() in payload.lower():
                return False
        return True
```

**Purpose:** Prevents the security scanner from becoming the attack vector. Even if an endpoint is vulnerable, we don't want to destroy production data while testing it.

---

### Component 8: ResourceRegistry

Tracks resources created during testing for cleanup:

```python
class ResourceRegistry:
    def register(self, resource_id, endpoint, method, user):
        """Track a resource for cleanup"""
        self.resources.append({
            "id": resource_id,
            "endpoint": endpoint,
            "method": "DELETE",
            "user": user
        })

    def cleanup(self):
        """Delete all tracked resources"""
        for resource in reversed(self.resources):
            self._request(
                method=resource["method"],
                url=f"{endpoint}/{resource['id']}"
            )
```

**Why needed?**
- IDOR and Injection testers create test resources
- These need to be cleaned up to avoid test data pollution
- Reverse order deletion (LIFO) handles foreign key constraints

---

## PART 5: MULTI-TARGET & ADVANCED FEATURES (20 minutes)

### Multi-Target Support (Phase 4)

**Input:**
```yaml
targets:
  - base_url: https://staging.myapp.com
    label: staging
    signup_endpoint: /api/auth/signup

  - base_url: https://dev.myapp.com
    label: dev
    signup_endpoint: /api/auth/signup
```

**Execution:**
- Each target runs the FULL test pipeline sequentially (not parallel)
- Each target gets its own test accounts
- Each target's findings aggregated into a unified report

**Output:**
```
RunResult(
    targets=[
        TargetResult(
            label="staging",
            base_url="https://staging.myapp.com",
            findings=[...],
            risk_rating="high"
        ),
        TargetResult(
            label="dev",
            base_url="https://dev.myapp.com",
            findings=[...],
            risk_rating="medium"
        )
    ],
    findings=[...],  # flattened across all targets
    threshold_breached=True  # if ANY target breaches
)
```

**Benefits:**
- Single run, multiple environments
- Unified report comparing staging vs dev
- Risk assessment across your entire stack

---

### DOM-Based XSS Detection (Phase 4)

**Traditional XSS detection** (server-side) catches errors in your code.
**DOM XSS** happens when the browser executes injected JavaScript.

**Example:**
```javascript
// Vulnerable code in your frontend
const search = new URLSearchParams(window.location.search).get('q');
document.getElementById('results').innerHTML = search;  // ← XSS here

// Attack
GET /search?q=<img src=x onerror=alert('xss')>
```

**How SecureProbe detects it:**
1. Spins up a headless browser (Playwright)
2. Navigates to endpoint with injected payload in query string
3. Listens for JavaScript execution signals:
   - `window.alert()` called
   - `window.onerror` fired
   - Injected HTML appearing in DOM

**Why optional?**
- Requires Playwright dependency (browser binaries)
- Slows down runs significantly
- Only needed if you have client-side rendering

---

### Blind SQL Injection Detection (Phase 4)

**Challenge:** Some endpoints suppress SQL errors and return a generic response.

**Example:**
```python
try:
    cursor.execute(f"SELECT * FROM users WHERE id={user_input}")
except:
    return {"status": "error"}  # ← Always this, regardless of SQL error
```

**Traditional detection** (error-based) fails because there's no error message.

**Boolean-based blind SQL detection:**
1. Send payload: `1 AND 1=1` (true condition)
2. Send payload: `1 AND 1=2` (false condition)
3. Compare responses
4. If true response differs from false response → vulnerability

**Example:**
```
True: SELECT * FROM users WHERE id=1 AND 1=1   → Returns 1 user ✓
False: SELECT * FROM users WHERE id=1 AND 1=2   → Returns 0 users
Difference detected → SQL Injection finding raised
```

---

### Second-Order Injection (Phase 4)

**Challenge:** Some injections are stored then executed later.

**Example:**
```python
# Step 1: Admin creates a report with a malicious name
POST /api/reports
{"name": "<img src=x onerror=alert('xss')>"}

# Step 2: Report is stored
# Step 3: User views report list
GET /api/reports
→ Response includes report name → XSS triggers here
```

**How SecureProbe detects it:**
1. Writes payload to a field (via create endpoint)
2. Reads that field back (via get endpoint)
3. Checks if payload executes or leaks information
4. Cleans up created resource

---

### Notifications (Phase 4)

**Slack notification:**
```
SecureProbe run complete — staging
Risk: HIGH | 3 findings (1 critical, 2 high)
Target: https://staging.myapp.com
Duration: 7m 42s
```

**Webhook notification:**
```json
POST https://your-internal-tool.com/securepro
{
  "status": "completed",
  "targets": [...],
  "findings": [...],
  "threshold_breached": true,
  "duration_seconds": 462
}
```

**Triggers:**
- `completed` — Every completed run
- `threshold_breached` — Only if findings exceed severity threshold
- `failed` — Only if run crashed

---

## PART 6: PRE-EMPTIVE Q&A (50+ minutes)

### Q1: "What if an endpoint is broken and returns 500?"

**A:** MisconfigTester intentionally triggers errors to check error verbosity. A broken endpoint is a data exposure risk — it might leak stack traces. We test for that and flag it.

If an endpoint is completely unreachable (network timeout), we log a warning and skip it. The run continues with other endpoints.

**Evidence in code:** `BaseTester._request()` catches exceptions and returns `None` instead of crashing.

---

### Q2: "How do we avoid actually damaging the target with injection testing?"

**A:** Three layers of safety:

1. **PayloadValidator blocklist** — We never send payloads containing `DROP TABLE`, `DELETE FROM`, `TRUNCATE`, etc.

2. **Read-only payloads where possible** — For SQL injection, we send `' OR '1'='1` (false positive check) instead of `DROP TABLE` (destructive).

3. **Test accounts and resource tracking** — Any write we do (create user, create document) is registered in `ResourceRegistry` and cleaned up at the end.

**Example:** InjectionTester creates a document as UserA, injects a payload in the document name, reads it back, checks if payload executes, then deletes the document.

---

### Q3: "What about false positives?"

**A:** Findings are only raised when we have:

1. **MisconfigTester:** Absence of header (deterministic)
2. **AuthTester:** 200 response when 401 expected (deterministic)
3. **InjectionTester:** All detection signals must align:
   - Content signal (payload in response) OR
   - Timing signal (response time > baseline × 3) AND
   - Clean baseline (uninjected request matches control)

**Conservative design:** We over-weight towards "likely real vulnerability" rather than "maybe a vulnerability".

---

### Q4: "How long does a typical run take?"

**A:** For a 30-endpoint API:
- Static analysis: 30 seconds
- Account creation: 10 seconds
- MisconfigTester: 3 minutes (fast, no writes)
- AuthTester: 2 minutes
- DataExposureTester: 2 minutes
- RateLimitTester: 5 minutes (intentional delays)
- IDORTester: 10 minutes (cross-user testing)
- InjectionTester: 15 minutes (multiple payloads per endpoint)
- Report synthesis: 2 minutes

**Total:** ~40 minutes for a typical app

**Bottlenecks:** Injection testing (many payloads) and rate limiting tests (intentional delays).

**Max safety limit:** 500 HTTP requests per run (prevents accidental DoS).

---

### Q5: "What if we change the API between runs?"

**A:** The `EndpointMap` is rebuilt from scratch every run (by parsing codebase or routes). If you added a new endpoint, it's automatically tested in the next run. No stale state.

**Evidence:** StaticAnalyzer always rebuilds, AccountManager always creates fresh accounts, ResultCollector is run-local.

---

### Q6: "Can we run this in CI/CD?"

**A:** Yes. The CLI exit code indicates status:

```bash
python -m securepro --config securepro.yml --fail-on high

# Exit code 0: no high/critical findings
# Exit code 1: high/critical findings found (fail the build)
# Exit code 2: agent crashed (fail the build)
```

**Example GitHub Actions:**
```yaml
- name: Run SecureProbe
  run: python -m securepro --config securepro.yml --fail-on high

- name: Upload report
  uses: actions/upload-artifact@v2
  with:
    name: security-report
    path: reports/
```

---

### Q7: "What about GraphQL or gRPC APIs?"

**A:** Not supported in v1-v4. SecureProbe is REST-only.

**Reason:** REST uses standard HTTP verbs and status codes. GraphQL uses POST for everything, requires custom query language parsing. Requires separate detection logic.

**Future:** Phase 5+ could add GraphQL support, but requires different payload generation and response parsing.

---

### Q8: "How are test accounts identified in the actual account system?"

**A:** All usernames are prefixed with `securepro_test_`, making them easy to find:

```
securepro_test_user_a_xyz123
securepro_test_user_b_xyz456
```

**Your ops team can:**
- Search for the prefix in user database
- Identify stale test accounts (created > N days ago)
- Delete manually if cleanup failed

---

### Q9: "What if the signup endpoint is broken?"

**A:** AccountManager catches this and returns `None`. The orchestrator detects this and:
- Skips AuthTester (needs accounts)
- Skips DataExposureTester (needs accounts)
- Skips IDORTester (needs accounts)
- Skips InjectionTester (needs accounts to do cross-user injection)
- Runs MisconfigTester (no auth needed)
- Runs RateLimitTester on public endpoints only

**Result:** Partial report, not complete failure. Report notes which tests were skipped and why.

---

### Q10: "Can we exclude specific endpoints?"

**A:** Yes. In config:

```yaml
injection:
  exclude_endpoints:
    - /api/admin/delete-everything  # Too dangerous
    - /api/payment/process           # Can't test with fake data
  max_payloads_per_endpoint: 20
```

Excluded endpoints are skipped by that specific tester but tested by others (e.g., excluded from InjectionTester but still tested by MisconfigTester).

---

### Q11: "How does the LLM know what kind of payload to generate?"

**A:** We pass the endpoint metadata to Claude:

```python
prompt = f"""
You are a security expert. Generate SQL injection payloads for this endpoint:

Path: /api/products
Method: GET
Parameters: search (string), category (string)
Description: Search products by name and category
Auth required: No

Generate 5 realistic SQL injection payloads that an attacker might try.
Exclude payloads that would DELETE or DROP.
Return as JSON array: ["payload1", "payload2", ...]
"""

response = claude.generate(prompt)
payloads = json.loads(response)
```

Claude understands context — for a search endpoint, it generates WHERE clause injection; for a name field, it generates string-based injection.

---

### Q12: "What's the difference between InjectionTester and the LLM-generated payloads?"

**A:**

- **InjectionTester logic** (deterministic): "For every input-bearing endpoint, send payloads and check for error messages, timing anomalies, or boolean differences"
- **LLM-generated payloads** (creative): "Given this endpoint's purpose, what payloads would a real attacker try?"

**They work together:**
1. InjectionTester asks Claude: "For `/api/products?search=`, give me 5 payloads"
2. Claude responds with contextually relevant payloads
3. InjectionTester sends each payload and evaluates the response
4. If response matches a vulnerability signal → finding raised

---

### Q13: "What happens if the target is behind authentication (OAuth, etc)?"

**A:** SecureProbe expects a `signup_endpoint` that creates accounts.

If your app uses **OAuth only** (no signup endpoint), you'd need to:
1. Provide manual signup credentials in config
2. Or modify your test environment to allow basic signup

**Current limitation:** SecureProbe doesn't support OAuth flow testing. It uses basic username/password accounts.

---

### Q14: "Can we run this against production?"

**A:** Technically yes, but **strongly discouraged**.

**Why it's risky:**
1. We create test accounts and usually delete them, but cleanup could fail
2. Rate limiting tests hammer endpoints (could impact real users)
3. Injection payloads, while safe, could still trigger alarms in WAF/IDS

**Recommendation:** Test against staging or a dedicated test environment.

---

### Q15: "What happens if we have 1000 endpoints?"

**A:** We cap at 500 requests per run (configurable max). Orchestrator would:
1. Parse all 1000 endpoints
2. Prioritize public/unauthenticated endpoints first
3. Stop when request budget exhausted
4. Report which endpoints weren't tested

**This prevents accidental DoS** against your own infrastructure.

---

### Q16: "How do we know the findings aren't fake?"

**A:** Every finding includes reproduction steps:

```
Title: Missing CORS Headers
Reproduction:
  curl -H "Origin: https://evil.com" https://api.example.com/api/users
Response Headers:
  Access-Control-Allow-Origin: *  ← This header should not be present
```

You can run the exact command and verify. Findings are deterministic — same run = same findings.

---

### Q17: "What's the difference between High and Critical severity?"

**A:**

| Severity | Definition | Example |
|----------|-----------|---------|
| **Critical** | Complete system compromise, no auth required | SQL injection allowing data theft |
| **High** | Significant risk, requires some conditions | Expired JWT tokens accepted |
| **Medium** | Exploitable, but limited impact | Missing security headers |
| **Low** | Best practice violation | Verbose error messages |
| **Info** | Observation with no security impact | Server header disclosure |

Severity is assigned by tester logic (deterministic), not by the LLM.

---

### Q18: "Can we retest after fixing a vulnerability?"

**A:** Yes, just run SecureProbe again. If you fixed the vulnerability, the next run won't report it.

**Future feature** (Phase 5+): "Remediation verification" — run, fix, run again, show before/after comparison.

---

### Q19: "Where are credentials stored?"

**A:** Never on disk. Always in memory only:

1. AccountManager creates accounts
2. Tokens stored in memory
3. Testers use tokens from memory
4. Cleanup deletes accounts
5. Process exits → memory freed

**Exception:** If you pass credentials manually in config (not recommended), they're stored in the YAML file. Use env vars instead.

---

### Q20: "How do we know the agent isn't stealing our API secrets?"

**A:** SecureProbe is open-source. You can audit the code. All HTTP requests are logged locally and visible. No data is sent to Anthropic except LLM prompts (which are anonymized — no PII, no credentials).

**Security profile:**
- No hardcoded API keys
- No external phone-home
- All requests logged locally
- Credentials never persisted
- Runs on-premises in your environment

---

### Q21: "What if we need a custom tester?"

**A:** The tester interface is pluggable:

```python
class CustomTester(BaseTester):
    def run(self, endpoints):
        findings = []
        for endpoint in endpoints:
            if self._custom_vulnerability_check(endpoint):
                findings.append(Finding(...))
        return findings

# Register in orchestrator
orchestrator.testers.append(CustomTester(config, accounts))
```

You can extend SecureProbe with domain-specific tests.

---

### Q22: "How does the report handle multiple findings on the same endpoint?"

**A:** Grouped by severity:

```
## Security Findings

### CRITICAL (1)

#### SQL Injection in /api/products?search=
[Details...]

#### IDOR in /api/documents/:id
[Details...]

### HIGH (2)
...
```

Each finding is separate entry, but table of contents groups by severity. Makes prioritization easy.

---

### Q23: "What if we run SecureProbe twice in parallel?"

**A:** **Don't do that.** Parallel runs on the same target will:
1. Create overlapping test accounts
2. Interfere with timing-based detection (both hammering endpoint)
3. Cause false positives

**Better:** Run one at a time, or against different targets.

---

### Q24: "How does the agent handle token expiration during a run?"

**A:** Tokens are created fresh at the start and used for the entire run (~40 mins). If an endpoint revokes tokens mid-run:

1. Request returns 401
2. Tester logs it as "unexpected 401"
3. Run continues (tester gracefully handles it)
4. Finding may not be raised if tester needed the token

**Mitigation:** Use long-lived test account tokens (e.g., no expiry for test accounts).

---

### Q25: "Can SecureProbe test WebSocket APIs?"

**A:** No. WebSocket requires persistent bidirectional connection. SecureProbe is built for stateless HTTP request/response testing.

**Future:** Phase 5+ could add WebSocket support.

---

## PART 7: TECHNICAL DECISIONS & TRADEOFFS (20 minutes)

### Decision 1: Sequential Testers vs Parallel

**Chosen:** Sequential

**Tradeoff:**
- **Pro:** Predictable, stable, respects rate limiting, resource dependencies work
- **Con:** Slower (~40 mins vs potential 10 mins in parallel)

**Why:** Rate limiting matters. We don't want to DoS staging servers. Predictability matters more than speed.

---

### Decision 2: Deterministic Tests, Not Heuristic

**Chosen:** Hardcoded rules (no LLM-based decision making)

**Example:**
- "If response code is 401, endpoint is auth-protected" ✓ (deterministic)
- "LLM decides if endpoint is auth-protected" ✗ (heuristic)

**Why:** Reproducibility. Same input = same output every time. LLM-based decisions are non-deterministic and hard to debug.

---

### Decision 3: Test Accounts vs No Accounts

**Chosen:** Create test accounts

**Tradeoff:**
- **Pro:** Can test auth, IDOR, data exposure, injection
- **Con:** Requires signup endpoint, cleanup can fail

**Why:** Auth bypass and IDOR are critical vulnerabilities. We can't test for them without accounts.

---

### Decision 4: REST Only, No GraphQL

**Chosen:** REST only (v1-v4)

**Why:** REST is standard (GET/POST/PUT/DELETE), responses are predictable. GraphQL requires query language parsing, custom payload generation. Too much complexity for v1.

---

### Decision 5: LLM for Payloads, Not Orchestration

**Chosen:** LLM only for payload generation and report writing

**Why:** Orchestration needs to be deterministic. If we let Claude decide "should we test this endpoint", results are unpredictable. Payloads can be creative; orchestration must be rigid.

---

### Decision 6: Throw Payloads vs Boolean Verification

**Chosen:** Multiple detection strategies (error-based, timing-based, boolean-based)

**Why:** Different servers respond differently. Some show error messages, some don't. We need multiple signals.

---

### Decision 7: Severity Threshold vs Finding Count Threshold

**Chosen:** Severity threshold (`fail_on: high`)

**Why:** 1 critical finding is worse than 10 low findings. Severity matters more than count.

---

### Decision 8: Rate Limiting in Code vs Config

**Chosen:** Both

**Code minimum:** 200ms hardcoded delay (safety)
**Config override:** Users can set custom per-endpoint delays

**Why:** Safety by default, but flexibility when needed.

---

## PART 8: LIVE DEMO WALKTHROUGH (Optional, 15 minutes)

### Demo Setup

```bash
# 1. Create a config file
cat > securepro.yml << EOF
base_url: https://api.example.com
signup_endpoint: /api/auth/signup
fail_on: high
output_format: [markdown, pdf, html]
EOF

# 2. Set API key
export ANTHROPIC_API_KEY=sk-ant-...

# 3. Run it
python -m securepro --config securepro.yml --quiet

# 4. Check output
ls -lh reports/
```

### Expected Output

```
✓ Parsing configuration
✓ Found 23 endpoints from codebase + routes
✓ Created test accounts
  - securepro_test_user_a_abc123
  - securepro_test_user_b_xyz789
✓ Running testers...

  MisconfigTester
  ├─ Missing CSP header: GET /api/users → Finding (medium)
  ├─ CORS accepts *: GET /api/public → Finding (high)
  ├─ Verbose error: POST /api/data → Finding (medium)
  └─ 3 findings

  AuthTester
  ├─ No token → 200 (expected 401): GET /api/profile → Finding (critical)
  ├─ Expired token accepted: GET /api/admin → Finding (high)
  └─ 2 findings

  DataExposureTester
  ├─ PII exposed (SSN): GET /api/users/:id → Finding (critical)
  └─ 1 finding

  RateLimitTester
  ├─ No rate limit: POST /api/login → Finding (medium)
  └─ 1 finding

  IDORTester
  ├─ User B accessed User A's document: GET /api/docs/:id → Finding (critical)
  └─ 1 finding

  InjectionTester
  ├─ SQL injection: GET /api/products?search= → Finding (critical)
  ├─ XSS: POST /api/comments → Finding (high)
  └─ 2 findings

✓ Deleted test accounts
✓ Writing reports...

Report paths:
  - Markdown: reports/securepro_report_20260323_160631.md
  - PDF:      reports/securepro_report_20260323_160631.pdf
  - HTML:     reports/securepro_report_20260323_160631.html

Summary:
  Total findings: 10
  Critical: 3
  High: 3
  Medium: 4

Severity threshold: fail_on=high
Status: THRESHOLD BREACHED (3 critical findings found)

Exit code: 1
```

---

## PART 9: COMMON OBJECTIONS & RESPONSES (20 minutes)

### Objection 1: "We already use Burp/OWASP ZAP, why do we need SecureProbe?"

**Response:** Burp and ZAP are powerful but:
- Heavy, require paid licenses
- Require security expertise to configure
- Not programmatic — hard to integrate into CI/CD
- Not aware of your codebase or business logic

**SecureProbe is:**
- Lightweight, free, open-source
- Programmatic API (one Python function call)
- Context-aware (understands your routes and endpoints)
- Built for dev workflow (run before every deploy)

**Use case:** Burp for deep pentesting. SecureProbe for automated self-audits before launch.

---

### Objection 2: "LLMs are unreliable, why trust the payloads?"

**Response:** The LLM only generates payloads. The vulnerability detection is deterministic rules:
- Error-based: Does the response contain a SQL error?
- Timing-based: Is the response time > baseline × 3?
- Boolean-based: Do true/false conditions differ?

If Claude generates a bad payload, it just won't trigger the detection rules. False negatives, not false positives.

---

### Objection 3: "This won't catch everything."

**Response:** Correct. No security scanner catches everything. SecureProbe covers:
- Security misconfigurations (OWASP Top 10 #5)
- Broken authentication (OWASP Top 10 #7)
- Sensitive data exposure (OWASP Top 10 #3)
- SQL injection (OWASP Top 10 #1)
- XSS (OWASP Top 10 #3)
- IDOR (OWASP Top 10 #1)
- Rate limiting

**It doesn't cover:**
- Business logic flaws
- Cryptography weaknesses
- Insecure dependencies
- Infrastructure misconfigurations

**Better:** Use SecureProbe + code review + dependency scanning.

---

### Objection 4: "Won't the LLM cost us too much?"

**Response:** Claude API is cheap:
- ~$0.003 per payload generation
- ~$0.05 per report synthesis
- Total cost per run: ~$1-2

Compare to hiring a security consultant ($5k+) or dealing with a breach.

---

### Objection 5: "We have sensitive data, can SecureProbe handle it?"

**Response:** SecureProbe only creates test accounts and test data. It never reads or sends production data to the LLM.

Example:
- Real user John Doe, email john@example.com
- Test user securepro_test_user_a_xyz, email securepro_test_xyz@example.com (random)

Only test data is used. Real user data stays safe.

---

### Objection 6: "Our API is proprietary, we can't share it with an AI company."

**Response:** Claude requests (payloads, findings, report metadata) are sent to Anthropic, but:
1. You control what data is sent via config
2. Exclude sensitive endpoints: `injection.exclude_endpoints: [/api/proprietary]`
3. Run on-premises (SecureProbe is open-source, runs locally)
4. No data is stored by Anthropic (stateless API calls)

---

## PART 10: ROADMAP & FUTURE (15 minutes)

### What's Done (v1.0 - v4.0)

- ✓ REST API security testing
- ✓ Configuration-driven scans
- ✓ 6 core testers
- ✓ Test account lifecycle
- ✓ Markdown/PDF/HTML reports
- ✓ LLM payload generation
- ✓ CI/CD integration
- ✓ Multi-target support
- ✓ Injection testing (error-based, timing-based, boolean-based, second-order)
- ✓ DOM-based XSS detection
- ✓ Notifications (Slack, webhook)

### Phase 5 Candidates

- **Time-based blind SQL injection** — as primary strategy, not just corroborating signal
- **Authenticated DOM XSS** — browser sessions with auth tokens
- **GraphQL support** — mutation testing, introspection scanning
- **Remediation verification** — re-test after fix to confirm resolution
- **Persistent scheduling** — run SecureProbe on a schedule
- **Web dashboard** — view reports, track trends over time

### Phase 6+ Ideas

- **API contract validation** — ensure API follows OpenAPI spec
- **Dependency scanning** — integrate with Snyk, check for vulnerable packages
- **Performance testing** — detect slow endpoints, N+1 queries
- **Concurrency testing** — race conditions, double-charge bugs
- **Business logic testing** — custom rules per domain (e.g., payment APIs)

---

## APPENDIX: CHEAT SHEET

### Quick Start

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python -m securepro --config securepro.yml
```

### Config Template

```yaml
base_url: https://api.example.com
signup_endpoint: /api/auth/signup
codebase_path: ./src
fail_on: high

rate_limit:
  enabled: true

idor:
  enabled: true

injection:
  enabled: true
  max_payloads_per_endpoint: 20
  blind_sql:
    enabled: true
    probe_count: 5
  second_order:
    enabled: true

dom_xss:
  enabled: false  # Requires Playwright

notify:
  slack:
    webhook_url: https://hooks.slack.com/...
    on: [completed, threshold_breached]
```

### Exit Codes

```
0 — Success, no findings above threshold
1 — Success, threshold breached
2 — Agent crashed
```

### CLI Flags

```bash
--config CONFIG.yml        # Config file
--fail-on SEVERITY        # Severity threshold (critical/high/medium/low/none)
--output-format FORMAT    # Format (markdown, pdf, html)
--output-path PATH        # Output directory
--quiet                   # Suppress progress logging
```

### Python API

```python
from securepro import agent

result = agent.run({
    "base_url": "https://api.example.com",
    "signup_endpoint": "/api/auth/signup",
    "fail_on": "high"
})

print(f"Status: {result.status}")
print(f"Findings: {len(result.findings)}")
print(f"Report: {result.report_paths['pdf']}")
```

---

## FINAL NOTES

### Presentation Tips

1. **Start with the problem** — "Developers need security testing but can't afford pentesters"
2. **Show the 10-step workflow** — Give specific examples at each step
3. **Live demo if possible** — Nothing beats watching it run
4. **Address the elephant** — "Yes, we use an LLM, and yes it's safe"
5. **Close with roadmap** — "Here's what's coming next"

### For Investors

Focus on:
- **Market size** — Thousands of startups launching APIs
- **Competitive advantage** — Deterministic + LLM = both safe and smart
- **Defensibility** — Hard to replicate without security + LLM expertise
- **Upsell path** — Free tool → Pro dashboard → Enterprise support

### For Technical Teams

Focus on:
- **Integration** — Works in CI/CD, programmatic Python API
- **Safety** — Explicit testing boundaries, resource cleanup, no data persistence
- **Transparency** — Open-source, deterministic, reproducible results
- **Extensibility** — Custom testers, pluggable LLM providers

---

**Total estimated presentation time: 2.5 - 3 hours (with Q&A)**
