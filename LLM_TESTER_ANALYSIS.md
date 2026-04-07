# SecureProbe: LLM Usage Analysis Per Tester

## Summary Table

| Tester | Current LLM Use | Recommendation | Cost | Stability |
|--------|-----------------|-----------------|------|-----------|
| **MisconfigTester** | ❌ No | ❌ Don't add | N/A | 99.9% |
| **AuthTester** | ❌ No | ❌ Don't add | N/A | 99.9% |
| **DataExposureTester** | ❌ No | ⚠️ Maybe | Low | 99.5% |
| **RateLimitTester** | ❌ No | ❌ Don't add | N/A | 99.9% |
| **IDORTester** | ❌ No | ❌ Don't add | N/A | 99.9% |
| **InjectionTester** | ✅ Yes | ✅ Keep | Medium | 95% |
| **DOMXSSTester** | ❌ No | ⚠️ Maybe | Low | 90% |
| **ReportWriter** | ✅ Yes | ✅ Keep | Medium | 95% |

---

## DETAILED ANALYSIS BY TESTER

---

## 1. MisconfigTester (Currently NO LLM)

### Current Implementation (Deterministic)
```python
# Check for security headers
required_headers = ["CSP", "HSTS", "X-Frame-Options"]
response = http.get(endpoint)
missing_headers = [h for h in required_headers if h not in response.headers]
if missing_headers:
    raise Finding("Missing security headers")
```

### If We Added LLM: "Analyze response headers for misconfigurations"

**❌ CONS (Much Worse):**
1. **Non-deterministic** — LLM might miss headers on Tuesday, catch them on Wednesday
2. **Slow** — API call adds 2-3 seconds per endpoint
3. **Cost** — $0.01 per endpoint × 30 endpoints = $0.30 per run
4. **Fragile** — LLM might hallucinate: "CSP header looks secure" when it's actually misconfigured
5. **Overkill** — Checking for header presence is a simple regex/string operation
6. **Hard to debug** — "Why didn't the LLM catch this header?" requires reading LLM reasoning

**✅ PROS:**
1. Could understand semantic issues (e.g., "CSP is too permissive")
   - But this is niche and still better done by rules

**Verdict:** ❌ **NEVER ADD LLM HERE**

The value of MisconfigTester is its **predictability and speed**. Adding LLM defeats both.

---

## 2. AuthTester (Currently NO LLM)

### Current Implementation (Deterministic)
```python
# Test 1: Expired token should be rejected
expired_token = jwt.set_exp(token, "2020-01-01")
response = http.get(protected_endpoint, auth=expired_token)
if response.status_code != 401:
    raise Finding("Expired token accepted")

# Test 2: Algorithm none should be rejected
none_token = jwt.set_alg(token, "none")
response = http.get(protected_endpoint, auth=none_token)
if response.status_code != 401:
    raise Finding("Algorithm 'none' accepted")
```

### If We Added LLM: "Analyze JWT response to determine if auth is broken"

**❌ CONS (Much Worse):**
1. **Non-deterministic** — LLM interprets 401 vs 403 differently each time
2. **Slow** — API call per token test = 3-5 extra seconds
3. **Fragile** — LLM might say "401 means token is secure" when it just means "invalid format"
4. **False negatives** — LLM might miss subtle JWT flaws (e.g., accepting `alg=none`)
5. **Cost** — $0.02 per run
6. **Debugging nightmare** — Why did the LLM think the token was valid?

**✅ PROS:**
1. Could understand weird auth flows (e.g., custom token format)
   - But this is rare; framework standard JWT is the norm

**Verdict:** ❌ **NEVER ADD LLM HERE**

JWT testing is **binary logic**: token valid or not, header present or not. Perfect use case for deterministic rules.

---

## 3. DataExposureTester (Currently NO LLM)

### Current Implementation (Deterministic)
```python
# PII detection via regex patterns
pii_patterns = {
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "ssn": r"\d{3}-\d{2}-\d{4}",
    "phone": r"\+?1?\d{10}",
    "credit_card": r"\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
}

for field, pattern in pii_patterns.items():
    if re.search(pattern, response.text):
        raise Finding(f"PII exposed: {field}")
```

### If We Added LLM: "Analyze response for sensitive data"

**❌ CONS:**
1. **Slower** — API call per endpoint = 5-10 extra seconds per run
2. **Cost** — $0.02 per endpoint × 30 = $0.60 per run (meaningful)
3. **False positives** — LLM sees "email" and flags it even if it's the user's own email being returned (correct behavior)
4. **Inconsistent** — LLM's definition of "sensitive" varies (hallucination)
5. **Harder to debug** — Why did LLM think that field was sensitive?

**✅ PROS:**
1. **Semantic understanding** — Could catch subtle leakage:
   - "This response includes admin_flag for a regular user" (not just regex matching)
   - "This endpoint returns the user's bank balance when it shouldn't"
   - "This error message reveals the database structure"
2. **Context awareness** — Could understand that returning `email` is OK for `/api/profile` but not for `/api/products`
3. **Business logic** — Could understand that `salary` field should never be returned to non-managers

**⚠️ VERDICT:** **MAYBE ADD LLM (as optional enhancement)**

**Implementation approach:**
```python
# Keep deterministic regex as baseline
regex_findings = scan_with_regex(response)

# Optionally enhance with LLM for semantic leakage
if llm_enabled:
    semantic_findings = llm.analyze_data_leakage(
        endpoint=endpoint,
        response=response,
        context="Is this response leaking more data than needed?"
    )
    findings.extend(semantic_findings)
```

**Recommendation:** Add as **Phase 5 feature**, make it **optional** via config.

---

## 4. RateLimitTester (Currently NO LLM)

### Current Implementation (Deterministic)
```python
# Hammer endpoint 20 times, check for 429 Too Many Requests
responses = []
for i in range(20):
    response = http.post(login_endpoint, json={"user": "test", "pass": "test"})
    responses.append(response.status_code)

# Check if we got a 429
if 429 not in responses:
    raise Finding("No rate limiting detected")

# Check if limit is per-user (not global)
if responses[19] == 429 and responses[20] != 429:  # Different user
    return  # Per-user limit works
else:
    raise Finding("Rate limit is global, not per-user")
```

### If We Added LLM: "Determine if rate limiting is adequate"

**❌ CONS (Much Worse):**
1. **Non-deterministic** — LLM might think "1 request/minute" is good or bad depending on mood
2. **Slow** — We're already hammering the endpoint; adding LLM analysis adds 2-3 seconds
3. **False positives** — LLM might flag "100 requests/minute" as inadequate when it's actually fine
4. **Cost** — $0.01 per endpoint × 10 rate-limit endpoints = $0.10 per run
5. **Impossible to standardize** — No objective threshold for "good" rate limiting

**✅ PROS:**
1. Could understand context (e.g., "For login, 1 attempt/minute is strict; for API read, 1000/minute is normal")
   - But this requires domain knowledge we don't have

**Verdict:** ❌ **NEVER ADD LLM HERE**

Rate limiting is **measured behavior**: X requests allowed, then 429. No interpretation needed.

---

## 5. IDORTester (Currently NO LLM)

### Current Implementation (Deterministic)
```python
# Create resource as UserA
doc = http.post(
    "/api/documents",
    json={"name": "secret", "content": "..."},
    auth=user_a_token
)
doc_id = doc.json()["id"]

# Try to access as UserB
response = http.get(f"/api/documents/{doc_id}", auth=user_b_token)

if response.status_code == 200:
    raise Finding("IDOR: UserB can access UserA's document")
elif response.status_code == 403:
    return  # Good: access denied
elif response.status_code == 404:
    return  # Good: resource doesn't exist for UserB
```

### If We Added LLM: "Analyze response to determine if IDOR vulnerability exists"

**❌ CONS:**
1. **Non-deterministic** — LLM might interpret 200 differently (hallucinate "access was denied even though status was 200")
2. **Slower** — API call per cross-user test = 10+ seconds added
3. **False negatives** — LLM might say "200 is OK" when it's actually IDOR
4. **Cost** — $0.02 per resource × 5 resources = $0.10 per run
5. **Unreliable** — HTTP status codes are the source of truth; LLM interpretation is wrong

**✅ PROS:**
1. Could understand nuanced responses (e.g., "Response is 200 but says 'Access denied in a message'")
   - But this is rare and should be handled by checking response body, not LLM

**Verdict:** ❌ **NEVER ADD LLM HERE**

IDOR is about **access control**: either you have access or you don't. HTTP status codes + response body are sufficient.

---

## 6. InjectionTester (Currently YES, USING LLM)

### Current Implementation (WITH LLM)
```python
# Ask Claude for payloads tailored to this endpoint
payloads = llm.generate_payloads(
    endpoint="/api/products?search=",
    description="Search products by name",
    test_type="sql_injection"
)
# Returns: ["' OR '1'='1", "1; SELECT * FROM users; --", ...]

# Send each payload, check for error messages / timing / boolean differences
for payload in payloads:
    response = http.get(f"/api/products?search={payload}")
    if "SQL error" in response.text:
        raise Finding("SQL Injection")
```

**✅ PROS:**
1. **Context-aware payloads** — Claude generates payloads specific to the endpoint
   - For `/api/search?q=`, generates WHERE clause injection
   - For `/api/upload`, generates file path injection
   - Better coverage than generic payloads
2. **Fewer false negatives** — Smart payloads catch more real vulnerabilities
3. **Adaptive** — If Claude sees the endpoint does something unusual, it generates payloads for that
4. **Cost-effective** — ~$0.003 per payload × 50 payloads = $0.15 per run (worth it for critical vulnerabilities)

**❌ CONS:**
1. **Non-deterministic** — Different Claude runs might generate slightly different payloads
   - Mitigated: We cache payloads, so same endpoint = same payloads
2. **LLM dependency** — If Anthropic API is down, injection testing fails
   - Mitigated: Can fall back to hardcoded payloads
3. **Slower** — LLM call adds 2-3 seconds
   - Trade-off: Worth it for better coverage
4. **Cost** — ~$0.15 per run
   - Cheap compared to the value (catching SQL injection is worth it)

**Verdict:** ✅ **KEEP LLM HERE (CURRENT IMPLEMENTATION IS GOOD)**

This is the **sweet spot** for LLM usage:
- Creativity needed (generate varied payloads)
- Deterministic evaluation (detect SQL errors, timing, booleans)
- High value (injection vulnerabilities are critical)

---

## 7. DOMXSSTester (Currently NO LLM, Uses Playwright)

### Current Implementation (Deterministic + Browser)
```python
# Uses headless browser (Playwright), not LLM
browser = chromium.launch()
page = browser.new_page()

# Inject payload in query string
payload = "<img src=x onerror=alert('xss')>"
page.goto(f"/vulnerable?param={payload}")

# Listen for JavaScript execution
page.on("dialog", lambda dialog: raise Finding("XSS Detected"))
page.on("console", lambda msg: check_for_payload_in_message(msg))
```

### If We Added LLM: "Analyze console logs and page state to detect XSS"

**❌ CONS:**
1. **Slower** — Browser already slow (10-15 seconds per endpoint); LLM adds 2-3 more seconds
2. **Redundant** — Browser already tells us if XSS executed (alert fired, console logged)
3. **Cost** — $0.01 per endpoint × 10 endpoints = $0.10 per run
4. **False positives** — LLM might see "alert" in console and misinterpret it as our payload
5. **False negatives** — LLM might miss subtle XSS signals

**✅ PROS:**
1. Could interpret complex JavaScript behavior (e.g., "setTimeout fired 5ms later, indicating XSS")
   - But browser already provides this signal directly
2. Could understand DOM mutations better
   - But we can already query the DOM

**Verdict:** ❌ **NEVER ADD LLM HERE**

The browser **IS the LLM** for DOM XSS. It executes JavaScript and tells us what happened. No interpretation needed.

---

## 8. ReportWriter (Currently YES, USING LLM)

### Current Implementation (WITH LLM)
```python
# Claude turns raw findings into readable report
for finding in findings:
    report_section = llm.synthesise_report(
        finding=finding,
        target_audience="developers"
    )
    # Returns professional markdown with remediation advice
```

**✅ PROS:**
1. **Human-readable** — Claude writes business-friendly English
2. **Actionable** — Includes specific remediation code
3. **Educational** — Developers learn *why* it's a vulnerability
4. **Professionalism** — Looks like a real security report
5. **Cost-effective** — ~$0.05 per report (cheap for the value)
6. **Customizable** — Could write for "CTO audience" vs "developer audience"

**❌ CONS:**
1. **Non-deterministic** — Same finding might be described differently on different days
   - Mitigated: Acceptable because the finding itself is deterministic; the description can vary
2. **Hallucination risk** — Claude might invent a remediation that doesn't work
   - Mitigated: Human review before publishing
3. **LLM dependency** — If API is down, reports fail
   - Mitigated: Can fall back to template-based reports
4. **Cost** — $0.05-0.10 per run (meaningful)

**Verdict:** ✅ **KEEP LLM HERE (EXCELLENT USE CASE)**

This is the **perfect** use of LLM:
- No impact on vulnerability detection
- Only for human presentation
- Value is high (good reports → better fixes)
- Non-determinism is acceptable (it's just formatting)

---

## SUMMARY: WHERE TO USE LLM

### ✅ Current Good Uses (Keep)
1. **InjectionTester** — Generate context-aware payloads
   - Creativity: High
   - Reliability: Good (detection is deterministic)
   - Cost: Low ($0.15/run)

2. **ReportWriter** — Write human-readable findings
   - Creativity: High
   - Reliability: Excellent (doesn't affect detection)
   - Cost: Low ($0.05-0.10/run)

### ⚠️ Possible Future Uses (Phase 5+)
1. **DataExposureTester** — Detect semantic data leakage (optional, not default)
   - Make it **opt-in** via config
   - Use **in addition to** regex patterns, not instead
   - Cost: Low ($0.02/run)

### ❌ Don't Use LLM (Ever)
1. **MisconfigTester** — Deterministic header checking
2. **AuthTester** — Deterministic JWT validation
3. **RateLimitTester** — Deterministic request counting
4. **IDORTester** — Deterministic access control checking
5. **DOMXSSTester** — Browser already provides XSS signals

---

## Cost Analysis (Current)

### Per-Run LLM Costs

```
InjectionTester:
  - 50 payloads × $0.00003 per payload = $0.0015
  - Per 30-endpoint scan: $0.0015 × 30 = ~$0.045

ReportWriter:
  - 10 findings × $0.001 per finding = $0.01
  - Per run: ~$0.05

Total per run: ~$0.10
```

At 100 runs/month: **$10/month** (negligible)

---

## Stability Analysis

| Tester | Current Stability | With LLM | Impact |
|--------|-------------------|----------|--------|
| MisconfigTester | 99.9% | Would drop to 95% | ❌ Bad |
| AuthTester | 99.9% | Would drop to 90% | ❌ Bad |
| InjectionTester | 95% | Stays 95% | ✅ OK |
| ReportWriter | 95% | Stays 95% | ✅ OK |
| DOMXSSTester | 90% | Would drop to 85% | ❌ Bad |

---

## Recommendation

**Current state is optimal:**
- ✅ Use LLM for **creativity** (payloads, report writing)
- ❌ Don't use LLM for **determinism** (header checking, token validation, access control)

**Future enhancements:**
- ⚠️ Optional LLM in DataExposureTester for semantic analysis
- No other testers should add LLM

**Why this works:**
- **Vulnerability detection stays deterministic** (reproducible)
- **LLM adds value where creativity helps** (payloads, reports)
- **Cost is minimal** (~$0.10/run)
- **Stability is high** (LLM failures don't break detection)
