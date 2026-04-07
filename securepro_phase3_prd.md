# SecureProbe — Product Requirements Document
## Phase 3

**Version:** 3.0
**Status:** Draft
**Last Updated:** March 2026
**Depends On:** Phase 2 (v2.0) complete and stable

---

## 1. Overview

Phase 3 introduces the two most technically demanding test categories in the SecureProbe roadmap: IDOR / access control testing and injection testing (SQL, XSS, command injection). Both require new infrastructure that was deliberately deferred from earlier phases to keep the architecture clean.

Phase 3 is the first phase where the agent actively attempts to exploit vulnerabilities rather than just observe misconfiguration or missing controls. This raises the stakes on both accuracy (false positives erode trust) and safety (payloads must be non-destructive by design).

---

## 2. Goals

- Detect IDOR vulnerabilities by testing whether UserB can access or modify resources owned by UserA
- Detect SQL injection, reflected/stored XSS, and command injection across all input-bearing endpoints
- Keep false positive rates low enough that every finding in the report is worth investigating — achieved by requiring two independent signals before elevating a finding above Info severity
- Remain non-destructive — no payloads that delete data, execute system commands on the target host, or exfiltrate real user data

---

## 3. Non-Goals (Phase 3)

- No second-order injection testing (e.g. payloads stored and triggered later by a different user)
- No DOM-based XSS — Phase 3 covers reflected and stored only
- No blind SQL injection via time-based techniques as a primary detection method — timing is used only as a secondary corroborating signal
- No authentication bypass via injection (e.g. `' OR 1=1 --`) — this is already partially covered by Phase 1's AuthTester
- No fuzzing of binary or file upload endpoints

---

## 4. What's New

### 4.1 IDOR Tester

Tests whether the access control layer correctly prevents one authenticated user from accessing or modifying another user's resources.

The tester operates in two stages. In the first stage it creates resources as UserA and records their IDs in a `ResourceRegistry`. In the second stage it attempts to read, update, and delete those resources authenticated as UserB. Any successful cross-user operation is a finding.

Auto-detection identifies resource endpoints from URL patterns containing path parameters (`:id`, `{id}`, `[id]`). Users can supplement or override this with an explicit resource list in config.

### 4.2 Injection Tester

Tests all input-bearing endpoints for SQL injection, reflected XSS, and command injection. For each endpoint, the LLM generates context-aware payloads based on the endpoint's path, method, and parameter names. Payloads are sent one at a time and responses are evaluated against two independent signal types before a finding is raised.

**Signal types:**

- **Content signal** — response body contains a known error fingerprint, a reflected payload, or a database/shell error pattern
- **Corroborating signal** — response time is anomalously high across three or more repeated probes of the same payload, OR the HTTP status code differs from the clean baseline for that endpoint

A finding is only raised when both a content signal and a corroborating signal are present. A content signal alone is logged as `Info`. No corroborating signal alone is logged at all — timing variance without content evidence is discarded as noise.

---

## 5. Updated Inputs

```python
agent.run({
    "base_url": "https://yourapp.com",
    "routes": [...],
    "codebase_path": "./src",
    "signup_endpoint": "/api/auth/signup",
    "llm_provider": "claude",
    "output_format": ["markdown", "pdf", "html"],
    "output_path": "./reports",
    "fail_on": "high",
    "rate_limit": { ... },
    "idor": {                                    # new — optional
        "resources": [                           # optional — omit for auto-detect
            {
                "create_endpoint": "POST /api/posts",
                "read_endpoint": "GET /api/posts/:id",
                "update_endpoint": "PUT /api/posts/:id",
                "delete_endpoint": "DELETE /api/posts/:id"
            }
        ],
        "auto_detect": True                      # default: True
    },
    "injection": {                               # new — optional
        "exclude_endpoints": [],                 # endpoints to skip
        "max_payloads_per_endpoint": 20,         # default: 20
        "timing_probe_count": 3,                 # repeated probes to confirm timing signal
        "timing_threshold_multiplier": 3.0       # response must be 3x baseline to flag
    }
})
```

---

## 6. IDOR — Test Scope and Severity

| Scenario | Severity |
|----------|----------|
| UserB can read a resource owned by UserA | High |
| UserB can update a resource owned by UserA | Critical |
| UserB can delete a resource owned by UserA | Critical |
| UserB receives a different error than expected (e.g. 200 vs 403) | Medium |

A "different error than expected" finding is raised when the response to a cross-user request is anything other than `403 Forbidden` or `404 Not Found`. A `401` suggests the token was not sent correctly (agent bug, not a finding). A `200` or `2xx` with content is a High or Critical depending on the HTTP method.

---

## 7. Injection — Test Scope and Severity

### 7.1 SQL Injection

Targets endpoints that accept string or integer inputs likely to be used in database queries — search fields, ID parameters, filter parameters, login fields.

Payload strategy: error-based detection first (triggers a database error message), with timing as a corroborating signal. No boolean-based blind injection in Phase 3.

| Signal combination | Severity |
|-------------------|----------|
| DB error in response + timing anomaly | Critical |
| DB error in response only | Info (flagged for review) |

### 7.2 Reflected XSS

Targets endpoints that reflect input back in the response — search fields, name fields, error messages, redirect parameters.

Payload strategy: inject a non-executing marker payload (e.g. `<img src=x>`) and check if it appears unescaped in the response body. Does not require a browser — purely response body analysis.

| Signal combination | Severity |
|-------------------|----------|
| Unescaped payload in response + status code matches baseline | High |
| Unescaped payload in response + status code differs from baseline | Medium |
| Partial encoding (e.g. `<` escaped but `"` not) | Low |

### 7.3 Stored XSS

Targets endpoints that write user input to a data store and subsequently return it to other users or in other responses. Requires a two-step probe: write the payload via a POST/PUT, then retrieve it via a GET and check if it appears unescaped.

Only tested on endpoints where static analysis or the route description suggests the field is user-displayable (e.g. `name`, `bio`, `comment`, `title`, `description`).

| Signal combination | Severity |
|-------------------|----------|
| Unescaped payload retrieved after write | High |

### 7.4 Command Injection

Targets endpoints that accept inputs likely to be passed to a shell command — file name fields, path parameters, export format fields, search with special character inputs.

Payload strategy: inject timing-based payloads (`; sleep 3`) and measure response time. Because timing is the primary signal here (command injection rarely produces visible output), Phase 3 requires three consistent timing probes before raising a finding.

| Signal combination | Severity |
|-------------------|----------|
| Consistent timing delay across 3 probes + response time 3x baseline | High |
| Inconsistent timing delay (1-2 of 3 probes) | Info (flagged for review) |

---

## 8. Resource Cleanup

Phase 3 creates real resources on the target app (to obtain IDs for IDOR testing). All resources created by the agent are tracked in `ResourceRegistry` and deleted at the end of the run in the same cleanup pass as test accounts.

If resource cleanup fails, the report flags each undeleted resource by endpoint and ID so the developer can remove them manually.

---

## 9. Safety Constraints

All injection payloads must be non-destructive by design:

- No `DROP`, `DELETE`, `TRUNCATE`, or `UPDATE` SQL statements
- No payloads that attempt to read sensitive system files (`/etc/passwd`, etc.)
- No payloads that attempt outbound network connections from the target
- XSS payloads use inert markers (`<img src=x>`) not executable scripts (`<script>alert(1)</script>`)
- Command injection payloads use only `sleep` / `ping` timing probes — no file writes, no data exfiltration

These constraints are enforced in the LLM system prompt for payload generation and validated with a blocklist in `InjectionTester` before any payload is sent.

---

## 10. Success Metrics (Phase 3)

- IDOR tester correctly identifies a resource accessible cross-user on a deliberately vulnerable test app
- IDOR tester produces zero false positives on an app with correctly enforced access control
- Injection tester detects SQL injection on a known-vulnerable endpoint (e.g. a SQLite-backed test app with raw string concatenation)
- Injection tester produces no Critical or High findings on a correctly parameterised app
- No destructive payload is ever sent — validated by a test that checks every generated payload against the blocklist before dispatch
- Phase 3 full run completes in under 8 minutes for an app with up to 30 routes

---

## 11. Future Candidates (Phase 4+)

- Second-order injection testing
- DOM-based XSS via headless browser
- Boolean-based blind SQL injection
- Multi-target support
- Slack / webhook notifications on threshold breach
