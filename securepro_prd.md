# SecureProbe — Product Requirements Document

**Version:** 1.0
**Status:** Draft
**Last Updated:** March 2026

---

## 1. Overview

SecureProbe is a Python-based, AI-augmented security testing agent that audits web applications for common vulnerabilities. It accepts a live base URL, an optional codebase path, and an optional route manifest, then autonomously runs a suite of security tests and produces a structured findings report in Markdown and PDF formats.

The agent exposes a clean Python API, runs tests deterministically, and uses an LLM — Claude by default, swappable — for context-aware payload generation and report writing.

---

## 2. Problem Statement

Most security testing tools fall into two camps: heavyweight enterprise scanners that are complex to configure, or naive fuzzers that throw static payloads without understanding context. Neither integrates naturally into a developer's workflow as a lightweight, programmable library.

Developers building web applications — especially early-stage products moving from private beta to public launch — need a tool they can run against their own app before real users do, without requiring a dedicated security team.

---

## 3. Goals

- Provide a programmatic Python API that any developer can call against their app
- Cover the three highest-impact vulnerability categories for web APIs in v1
- Generate a human-readable, actionable report with severity ratings and reproduction steps
- Be LLM-provider agnostic — Claude is the default, but swappable
- Operate safely by default — test accounts are created and cleaned up, no production data is touched

---

## 4. Non-Goals (v1)

- No browser-based UI or dashboard
- No CI/CD integration (planned for v2)
- No support for GraphQL APIs — REST only in v1
- No authenticated scanning of admin-only routes beyond what test accounts can access
- No OWASP Top 10 full coverage — v1 covers 3 of 10 categories

---

## 5. Target Users

**Primary:** Solo developers and small engineering teams building REST APIs who want to self-audit before launch.

**Secondary:** Security-conscious founders at early-stage startups who want automated coverage without hiring a penetration tester.

---

## 6. V1 Scope — Vulnerability Categories

### 6.1 Security Misconfigurations

Tests response headers, CORS policy, error verbosity, and transport security. Runs first — no auth required, no writes.

- Missing or misconfigured security headers (CSP, X-Frame-Options, HSTS, X-Content-Type-Options)
- CORS policy accepting wildcard origins
- HTTP used instead of HTTPS
- Verbose error messages exposing stack traces or internal paths
- Debug mode indicators in responses

### 6.2 Broken Authentication and Session Management

Tests authentication enforcement, token handling, and session behaviour.

- Endpoints accessible without a valid token
- Expired tokens accepted by the server
- Malformed or tampered JWTs accepted
- No rate limiting on login or token refresh endpoints
- Tokens with weak signing algorithms (none, HS256 with empty secret)
- Missing token expiry — no `exp` claim in JWT

### 6.3 Sensitive Data Exposure

Tests whether API responses or error messages leak data that should be private.

- PII fields returned in responses beyond what the endpoint purpose requires
- Internal file paths, stack traces, or server details in error responses
- Secrets or API keys appearing in response bodies or headers
- Overly broad response payloads — mass assignment exposure

---

## 7. Inputs

```python
agent.run({
    "base_url": "https://yourapp.com",         # required
    "routes": [...],                            # optional
    "codebase_path": "./src",                   # optional
    "signup_endpoint": "/api/auth/signup",      # required for auth tests
    "llm_provider": "claude",                   # default: "claude"
    "output_format": ["markdown", "pdf"],       # default: both
    "output_path": "./reports"                  # default: current dir
})
```

Route dict schema:

```python
{
    "path": "/api/users/:id",
    "method": "GET",
    "auth_required": True,
    "description": "Fetch a user by ID"
}
```

---

## 8. Outputs

A structured report containing:

- **Executive summary** — overall risk score, number of findings by severity
- **Findings** — one entry per vulnerability, with severity, affected endpoint, description, reproduction steps, and recommended fix
- **Tested surface** — list of all endpoints tested and which checks were run
- **Test accounts** — confirmation that accounts were created and deleted

### Severity Definitions

| Severity | Definition |
|----------|------------|
| Critical | Direct data exposure or full auth bypass |
| High | Significant risk requiring prompt attention |
| Medium | Exploitable under specific conditions |
| Low | Best practice violations with limited direct impact |
| Info | Observations with no direct security impact |

---

## 9. Test Account Lifecycle

1. Agent calls `signup_endpoint` to create two test accounts (UserA, UserB)
2. Agent authenticates both and stores tokens in memory only
3. Tests run using these accounts
4. On completion or on error, agent deletes both accounts
5. If cleanup fails, the report flags this explicitly

---

## 10. LLM Usage

**Payload generation** — given an endpoint's path, method, and parameters, the LLM generates contextually relevant test payloads tailored to what that endpoint does.

**Report writing** — the LLM synthesises raw test results into human-readable findings with remediation advice specific to the vulnerability found.

The LLM is never used for orchestration decisions. Which tests to run, in what order, and how to interpret HTTP status codes are all deterministic Python logic.

---

## 11. Success Metrics (v1)

- Correctly identifies misconfigured CORS on a deliberately misconfigured test server
- Correctly flags missing security headers
- Correctly identifies an unprotected endpoint returning 200 without auth
- Correctly identifies a JWT with `alg:none` being accepted
- Produces a complete report in under 3 minutes for an app with up to 30 routes
- Zero false positives on a correctly configured reference app

---

## 12. V2 Candidates

- Access control / IDOR testing
- Injection testing — SQL, XSS, command injection
- Rate limiting checks as a standalone category
- CI/CD integration via GitHub Actions
- HTML report format
- Severity threshold flag — fail the run if any Critical finding is found
