# LLM Parameter Extraction Layer: Brainstorm & Design

**Date:** March 23, 2026
**Concept:** Add an LLM-powered parameter extraction layer before the testing pipeline to intelligently determine what to test and how.

---

## PROBLEM: Current StaticAnalyzer Limitations

### Current Approach (Regex-Based)

```python
# StaticAnalyzer uses regex to find routes
patterns = [
    r"router\.get\('([^']+)',",      # Express
    r"@app\.get\('([^']+)'\)",       # FastAPI
    r"export async function GET",    # Next.js
]

# Result: Just route paths
Endpoint(
    path="/api/users/:id",
    method="GET",
    auth_required=True,  # inferred from middleware context
    description=None  # ❌ We don't know what this endpoint does
)
```

### What We Miss

1. **Business Logic**
   - Is this endpoint used for payments? (needs extra care)
   - Is this endpoint admin-only? (different test strategy)
   - Is this a file upload endpoint? (different injection payloads)

2. **Data Sensitivity**
   - Does this endpoint handle PII? (health data, financial data)
   - Is this endpoint critical? (should fail-fast on error)
   - What data flows through this endpoint?

3. **Testing Strategy**
   - Should we test rate limiting on this endpoint?
   - Should we test IDOR on this endpoint?
   - Are there custom validation rules to bypass?

4. **Parameter Intelligence**
   - What does the `search` parameter do?
   - Is `user_id` a resource owner check or just a filter?
   - What are the valid values for `status` parameter?

5. **Threat Model**
   - What's the attack surface for this endpoint?
   - What's the worst-case impact?
   - Is this endpoint exposed to unauthenticated users?

---

## SOLUTION: LLM Parameter Extraction Layer

### Architecture Change

```
Input Config
    │
    ▼
┌─────────────────────────────────────────────┐
│ StaticAnalyzer (Regex-based)                │
│ → Finds route paths, methods, basic metadata│
└──────────────────┬──────────────────────────┘
                   ▼
┌─────────────────────────────────────────────┐
│ LLM Parameter Extractor (NEW)               │
│ → Understands business logic                │
│ → Determines testing strategy               │
│ → Extracts sensitive data fields            │
│ → Provides context to testers               │
└──────────────────┬──────────────────────────┘
                   ▼
┌─────────────────────────────────────────────┐
│ Enhanced EndpointMap                        │
│ {                                           │
│   path: "/api/users/:id",                  │
│   method: "GET",                           │
│   description: "Fetch user by ID",         │
│   sensitivity_level: "high",               │
│   data_category: "PII",                    │
│   owner_check: "user_id matches :id",      │
│   requires_testing: {                      │
│     "idor": true,                          │
│     "data_exposure": true,                 │
│     "injection": false,                    │
│     "rate_limiting": false                 │
│   },                                       │
│   injection_payloads_hint: "user_id",      │
│   business_logic: "Returns authenticated..." │
│ }                                          │
└──────────────────┬──────────────────────────┘
                   ▼
            Orchestrator
                   ▼
              [TESTERS]
```

---

## WHAT THE LLM EXTRACTION LAYER DOES

### Step 1: Receive Endpoint Metadata + Codebase Context

```python
llm_extractor.analyze({
    "endpoints": [
        Endpoint(path="/api/users/:id", method="GET"),
        Endpoint(path="/api/payments", method="POST"),
        Endpoint(path="/api/search", method="GET"),
    ],
    "codebase_context": {
        "readme": "This is a fintech API...",
        "handlers": "def get_user(user_id): ...",
        "models": "class User: email, phone, ssn, balance",
        "middleware": "auth_required(), admin_only()",
    }
})
```

### Step 2: Ask LLM Strategic Questions

```python
prompt = """
You are a security architect. Analyze this API endpoint:

Endpoint: GET /api/users/:id
Route Handler Code:
    def get_user(user_id):
        user = db.query(User).filter(id == user_id).first()
        if not user.id == current_user.id:
            raise 403
        return {
            "id": user.id,
            "email": user.email,
            "phone": user.phone,
            "ssn": user.ssn,
            "balance": user.balance,
            "home_address": user.home_address
        }

Project Context:
- This is a fintech API
- Handles real user financial data
- Users can update their own profiles
- SSN is stored for compliance verification

For this endpoint, determine:
1. Sensitivity level (low/medium/high/critical)
2. What data category does it handle? (PII/financial/health/public)
3. Is there an owner check? If so, describe it
4. What vulnerability tests are relevant? (idor/injection/data_exposure/rate_limit)
5. What are the dangerous parameters to inject into?
6. What's the worst-case attack scenario?
7. Business logic description (1 sentence)

Return as JSON.
"""

response = llm.extract_parameters(prompt)
# Returns:
{
    "sensitivity_level": "critical",
    "data_category": ["PII", "financial"],
    "owner_check": "current_user.id == user_id (good)",
    "requires_testing": {
        "idor": true,      # Check if owner check can be bypassed
        "data_exposure": true,  # SSN, balance shouldn't be returned
        "injection": false,  # No input params
        "rate_limiting": false,
        "auth": true       # Verify 403 is raised for wrong user
    },
    "injection_params": [],  # No injectable params
    "risk_scenario": "Return another user's financial data and SSN",
    "business_logic": "Returns authenticated user's profile with sensitive data"
}
```

### Step 3: Enrich EndpointMap with Intelligence

```python
@dataclass
class EnhancedEndpoint:
    # Original metadata
    path: str
    method: str
    auth_required: bool

    # LLM-extracted intelligence
    sensitivity_level: Literal["low", "medium", "high", "critical"]
    data_categories: list[str]  # ["PII", "financial", "health", "public"]
    business_logic: str
    owner_check_description: str | None

    # Testing strategy
    requires_testing: dict[str, bool]  # {idor: true, injection: false, ...}
    injection_candidates: list[str]  # Parameters to inject into
    dangerous_fields: list[str]  # Fields that shouldn't be in response

    # Context for testers
    attack_scenario: str
    data_flow_description: str
    compliance_notes: str
```

### Step 4: Pass Intelligence to Testers

```python
# InjectionTester receives enhanced context
injection_tester.run(enhanced_endpoints)

# Inside InjectionTester:
for endpoint in endpoints:
    if endpoint.injection_candidates:
        # Only test parameters flagged by LLM as dangerous
        for param in endpoint.injection_candidates:
            payloads = llm.generate_payloads(
                endpoint=endpoint,
                parameter=param,
                context=endpoint.attack_scenario
            )
    # If no injection_candidates, skip this endpoint
```

---

## DETAILED DESIGN: What LLM Should Extract

### 1. Sensitivity Level Classification

```python
SENSITIVITY_LEVELS = {
    "low": "Public data, no sensitive information",
    "medium": "Internal data, some business logic",
    "high": "User personal data (PII), financial data",
    "critical": "Payment processing, health data, authentication"
}

# Example
GET /api/products → low
GET /api/user/profile → high
POST /api/payments → critical
GET /api/public-docs → low
```

**Why it matters:**
- Critical endpoints get tested more thoroughly
- Order testers run (critical first)
- Determine if partial failures are acceptable
- Adjust timeout/retry strategy

---

### 2. Data Category Classification

```python
DATA_CATEGORIES = [
    "public",
    "internal",
    "pii",  # email, phone, name, address
    "financial",  # balance, transactions, credit card
    "health",  # medical history, prescriptions
    "auth",  # passwords, tokens, sessions
    "business_logic",  # proprietary algorithms
]

# Example
POST /api/comments → ["public"]
GET /api/user/balance → ["financial", "pii"]
POST /api/diagnose → ["health", "pii"]
GET /api/admin/users → ["pii", "financial", "auth"]
```

**Why it matters:**
- DataExposureTester knows what fields to look for
- Different PII patterns for health vs financial
- Severity calculation (financial breach = critical, public data = low)
- Compliance checks (GDPR for EU users, HIPAA for health, PCI for payments)

---

### 3. Owner Check Detection

```python
# LLM analyzes code to understand ownership logic

endpoint: GET /api/documents/:id

# Good owner check
if request.user_id != document.owner_id:
    return 403  # ✅ IDOR protection

# Bad owner check
if document.private:
    return 403  # ❌ Not checking owner, just privacy flag

# No owner check
return document  # ❌ IDOR vulnerability

# LLM output:
{
    "has_owner_check": true,
    "owner_check_quality": "good",
    "vulnerable_to_idor": false,
    "owner_check_description": "Verifies request.user_id == document.owner_id before returning",
    "idor_bypass_ideas": [
        "Try using another user's ID in the URL",
        "Try modifying the owner_id in request body",
        "Try accessing with null user_id"
    ]
}
```

**Why it matters:**
- IDORTester knows exactly which endpoints are vulnerable
- Focuses testing on endpoints with weak owner checks
- Suggests specific attack vectors

---

### 4. Testing Requirements Matrix

```python
requires_testing = {
    # Determined by endpoint type and sensitivity
    "misconfig": true,      # All endpoints
    "auth": endpoint.auth_required,
    "data_exposure": endpoint.sensitivity_level in ["high", "critical"],
    "rate_limiting": endpoint.method == "POST" or endpoint.sensitive,
    "idor": endpoint.has_owner_check,
    "injection": len(endpoint.injectable_params) > 0,
    "dom_xss": endpoint.client_rendered,
    "blind_sql": endpoint.potentially_queried_with_input,
    "second_order": endpoint.stores_user_input,
}

# Example outputs
GET /api/public → {misconfig: true, auth: false, ...}
GET /api/user/balance → {misconfig: true, auth: true, data_exposure: true, idor: true, ...}
POST /api/comments → {all: true, rate_limiting: true, injection: true, second_order: true}
POST /api/payments → {all: true, rate_limiting: critical, idor: critical, injection: critical}
```

**Why it matters:**
- Orchestrator skips unnecessary tests (saves time)
- Focuses on likely vulnerabilities
- Reduces false positives (only test IDOR if there's an owner check to bypass)

---

### 5. Parameter Intelligence

```python
injection_candidates = {
    # Only parameters that could be injected
    "search": {
        "type": "string",
        "used_in": "SQL WHERE clause",
        "dangerous": true,
        "payload_hints": ["sql_injection", "wildcard_bypass"],
    },
    "category": {
        "type": "enum",
        "values": ["electronics", "books", "clothing"],
        "used_in": "exact match filter",
        "dangerous": false,
    },
    "limit": {
        "type": "integer",
        "used_in": "LIMIT clause",
        "dangerous": false,  # Integer validation should catch this
    }
}

# InjectionTester uses this to:
# 1. Skip non-injectable params (category, limit)
# 2. Focus on dangerous params (search)
# 3. Generate payloads specific to how it's used (SQL WHERE)
```

**Why it matters:**
- Avoid testing parameters that can't be injected
- Generate context-aware payloads (SQL WHERE vs ORDER BY vs LIKE)
- Speed up injection testing
- Reduce false positives

---

### 6. Dangerous Fields Flagger

```python
dangerous_fields = {
    # Fields that shouldn't be in response for this endpoint
    "ssn": "Financial/identity PII",
    "password_hash": "Authentication secret",
    "admin_flag": "Authorization info",
    "api_key": "Credential",
    "credit_card": "Financial PII",
    "home_address": "Location PII",
    "medical_history": "Health PII",
}

# DataExposureTester uses this to:
# 1. Know exactly what fields to look for
# 2. Flag them if present in response
# 3. Calculate severity based on field type

# Example
GET /api/users/:id
Response: {
    "id": 123,
    "email": "user@example.com",  # ✅ OK for this endpoint
    "ssn": "123-45-6789",  # ❌ DANGEROUS - shouldn't be here
    "password_hash": "...",  # ❌ DANGEROUS
    "admin_flag": false  # ❌ DANGEROUS - reveals authorization
}

Finding: "PII Exposure: SSN, password_hash, admin_flag returned in response"
```

**Why it matters:**
- Precise data exposure detection
- No regex false positives
- Severity based on field type

---

## IMPLEMENTATION: Multi-Pass LLM Strategy

### Pass 1: Quick Endpoint Analysis (Parallel)

```python
# Analyze each endpoint independently, in parallel
# Fast because no cross-endpoint context needed

for endpoint in endpoints:
    llm.analyze_endpoint(
        path=endpoint.path,
        method=endpoint.method,
        handler_code=extracted_handler_code,
        timeout=5  # Fast
    )
```

**Cost:** ~$0.001 per endpoint × 30 endpoints = **$0.03**
**Speed:** 5 seconds per endpoint in parallel = **5-10 seconds total**
**Parallelizable:** Yes

---

### Pass 2: Cross-Endpoint Flow Analysis (Sequential)

```python
# Analyze data flows between endpoints
# Slower because it needs full context

llm.analyze_data_flows(
    endpoints=all_endpoints,
    models=database_models,
    relationships=entity_relationships,
    context="This is a fintech API with user accounts and transactions"
)

# Returns:
{
    "write_read_pairs": [
        {
            "write_endpoint": "POST /api/comments",
            "read_endpoint": "GET /api/comments/:id",
            "stored_field": "content",
            "vulnerable_to_second_order": true
        }
    ],
    "data_dependencies": [
        {
            "parent_endpoint": "GET /api/user/:id",
            "child_endpoint": "GET /api/user/:id/transactions",
            "dependency": "user_id"
        }
    ]
}
```

**Cost:** ~$0.05 per run
**Speed:** 10-15 seconds
**Parallelizable:** No

---

### Pass 3: Threat Model Analysis (Sequential)

```python
# Determine attack scenarios and severity

llm.generate_threat_model(
    endpoints=all_endpoints,
    data_sensitivity=sensitivity_scores,
    business_context="Fintech, PCI-DSS compliant"
)

# Returns:
{
    "critical_endpoints": [...],
    "attack_vectors": [
        {
            "endpoint": "GET /api/user/balance",
            "vector": "IDOR: Enumerate user IDs, read all balances",
            "impact": "Financial data theft",
            "severity": "critical"
        }
    ],
    "compliance_risks": [
        {
            "endpoint": "GET /api/user/ssn",
            "risk": "GDPR violation if SSN exposed",
            "severity": "critical"
        }
    ]
}
```

**Cost:** ~$0.02 per run
**Speed:** 5-10 seconds
**Parallelizable:** No

---

## COST ANALYSIS

### Current Costs (Regex-based)
```
StaticAnalyzer: $0.00
Per-run cost: $0.00
```

### New Costs (LLM Parameter Extraction)
```
Pass 1 (Endpoint analysis): ~$0.03
Pass 2 (Data flow analysis): ~$0.05
Pass 3 (Threat modeling): ~$0.02
Per-run cost: ~$0.10

But we save by skipping unnecessary tests:
- Skip injection tests on non-injectable endpoints: -2 minutes, -$0.05
- Skip IDOR tests where no owner check exists: -3 minutes, -$0.08
- Skip DOM XSS on server-rendered endpoints: -10 minutes, -$0.10

Net savings per run: 5-15 minutes + $0.23
Cost/benefit: ~$0.10 LLM cost vs. $0.23 saved + better coverage
```

**Recommendation:** **Worth it if run time is > 30 minutes**

---

## PROS: Why Add This Layer

### 1. **Eliminate False Negatives**
- Regex misses business logic vulnerabilities
- LLM understands: "This endpoint should never return SSN"
- Example: Catch PII exposure that regex can't pattern-match

### 2. **Reduce False Positives**
- Don't test rate limiting on read-only GET endpoints
- Don't test IDOR on endpoints with no owner model
- Don't test injection on enum parameters
- Save time by skipping irrelevant tests

### 3. **Context-Aware Testing**
- InjectionTester knows what params are actually injectable
- DataExposureTester knows what fields should never be exposed
- IDORTester focuses on endpoints with access control gaps
- ReportWriter understands business impact

### 4. **Smarter Payload Generation**
- LLM generates payloads based on how the parameter is used
- For `search` in SQL: `' OR '1'='1`
- For `status` enum: Test invalid values
- For `user_id`: Focus on IDOR vectors

### 5. **Better Risk Assessment**
- Severity not just "SQL injection = critical"
- But "SQL injection in payment endpoint = CRITICAL", "in comment endpoint = HIGH"
- Business logic + vulnerability type = real risk

### 6. **Compliance-Aware**
- LLM understands compliance requirements
- "This endpoint handles health data → HIPAA applies → any exposure is critical"
- "This endpoint handles SSN → PCI-DSS → must be tested thoroughly"

### 7. **Time Savings**
- Skip endpoints that don't need certain tests
- 30-endpoint scan: 40 minutes → potentially 20-25 minutes
- Especially valuable for frequent CI/CD runs

### 8. **Knowledge Capture**
- LLM analysis documents what each endpoint does
- Developers learn why tests are run
- Creates a "security knowledge" of the API

---

## CONS: Why This Is Risky

### 1. **LLM Hallucination**
- LLM might misunderstand the code
- "I think this endpoint has IDOR" but actually doesn't
- False vulnerability reports

**Mitigation:** Always include "explanation" field; if LLM can't explain, don't trust it

### 2. **Complexity**
- 3-pass LLM analysis adds complexity
- More failure modes
- Harder to debug: "Why did the LLM decide this endpoint needs IDOR testing?"

**Mitigation:** Make each pass optional, fall back to simple config if LLM fails

### 3. **Cost Increase**
- $0.10 per run (currently free)
- At 100 runs/month: $10/month (acceptable, but not free anymore)

**Mitigation:** Only run when codebase changes, cache results

### 4. **Non-Determinism**
- Claude might analyze the endpoint differently on Tuesday vs Friday
- Same endpoint might get different testing strategy

**Mitigation:** Cache analysis results, re-run only on codebase changes

### 5. **Security Risk**
- LLM sees all your source code
- If codebase is proprietary, sending to Anthropic might be policy violation

**Mitigation:** On-premise LLM option, or run LLM analysis in customer's environment

### 6. **False Negatives**
- If LLM thinks "no IDOR here", tester skips testing
- Real IDOR vulnerability is missed

**Mitigation:** Conservative defaults; always test critical endpoints even if LLM says no

### 7. **Latency**
- Adds 20-30 seconds to scan startup
- For quick CI/CD runs, this is overhead

**Mitigation:** Run LLM analysis once, cache results, use cached results on subsequent runs

---

## RECOMMENDED IMPLEMENTATION STRATEGY

### Phase: **Phase 5+ (Not Phase 4)**

### Start with Limited Scope

```python
# Option 1: Sensitivity Level Only (Low Risk)
llm_analyzer.classify_sensitivity(endpoints)
# Returns: {endpoint: "low" | "high" | "critical"}
# Use for: Ordering tests, severity calculation

# Option 2: Owner Check Detection (Medium Risk)
llm_analyzer.detect_owner_checks(endpoints, codebase)
# Returns: {endpoint: {has_check: bool, quality: "good"/"bad"}}
# Use for: Deciding whether to run IDORTester

# Option 3: Full Parameter Extraction (High Risk)
llm_analyzer.extract_parameters(endpoints, codebase)
# Returns: Enhanced endpoint with all intelligence
# Use for: All testers
```

**Recommendation:** Start with **Option 1 (Sensitivity)**

---

### Implementation Phases

#### Phase 5a: Sensitivity Classification
```python
# Simplest form, lowest risk
llm_analyzer.classify_sensitivity()

# Uses this to:
# - Run testers in priority order (critical first)
# - Calculate final severity (vulnerability + sensitivity)
# - Determine fail_on threshold matching
```

**Cost:** $0.01/run
**Risk:** Low (used for prioritization, not test logic)
**Time to implement:** 1 week
**Benefit:** Better risk scoring

#### Phase 5b: Parameter Intelligence
```python
# Medium complexity
llm_analyzer.extract_parameters()

# Uses this to:
# - Skip injection tests on non-injectable params
# - Skip IDOR tests on endpoints with weak ownership
# - Generate context-aware payloads
```

**Cost:** $0.05/run
**Risk:** Medium (affects test execution)
**Time to implement:** 3 weeks
**Benefit:** Faster scans + better coverage

#### Phase 5c: Data Flow Analysis
```python
# Most complex, highest value
llm_analyzer.analyze_data_flows()

# Uses this to:
# - Auto-detect write-read pairs for second-order injection
# - Trace data through endpoint chain
# - Detect compliance issues
```

**Cost:** $0.10/run
**Risk:** High (affects test strategy)
**Time to implement:** 4 weeks
**Benefit:** Catch second-order vulnerabilities

---

## ALTERNATIVE: Hybrid Approach

Instead of fully replacing regex, **augment it**:

```python
class HybridAnalyzer:
    def analyze(self, endpoints, codebase):
        # Phase 1: Fast regex-based extraction
        basic_metadata = regex_analyzer.extract(endpoints)

        # Phase 2: Selective LLM enhancement
        # Only use LLM for endpoints that:
        # - Have complex logic (long handler)
        # - Are sensitive (based on URL/method)
        # - Are ambiguous to regex

        sensitive_endpoints = filter_sensitive(basic_metadata)
        llm_analysis = llm_analyzer.analyze(sensitive_endpoints)

        # Phase 3: Merge results
        return merge(basic_metadata, llm_analysis)
```

**Benefits:**
- Regex handles 80% of endpoints quickly
- LLM focuses on critical/complex endpoints
- Cost: ~$0.03/run instead of $0.10/run
- Fastest implementation

---

## PROPOSED CONFIG SCHEMA

```yaml
base_url: https://api.example.com

# NEW: LLM parameter extraction
llm_analysis:
  enabled: true
  level: "sensitivity"  # sensitivity | parameters | flows
  cache: true  # Cache results across runs
  context: |
    This is a fintech API. Handles user accounts, transactions,
    and payments. PCI-DSS compliant.

# Existing config
signup_endpoint: /api/auth/signup
fail_on: high
```

---

## MOCK EXAMPLE OUTPUT

### Input: Codebase + 3 Endpoints

```python
# In API code:
@app.get("/api/users/:id")
def get_user(user_id):
    user = db.query(User).filter(id == user_id).first()
    if user.id != current_user.id:
        return 403
    return {
        "id": user.id,
        "email": user.email,
        "ssn": user.ssn,  # ❌ Shouldn't be here
        "balance": user.balance  # ❌ Shouldn't be here
    }

@app.post("/api/users/:id/transfer")
def transfer_money(user_id, amount, recipient_id):
    # Transfer money from user_id to recipient_id
    execute_transfer(user_id, amount, recipient_id)
    return {"status": "success"}

@app.get("/api/products")
def search_products(search=""):
    results = db.query(Product).filter(name.like(f"%{search}%")).all()
    return results
```

### LLM Analysis Output

```json
{
  "analysis_timestamp": "2026-03-23T15:00:00Z",
  "endpoints": [
    {
      "path": "/api/users/:id",
      "method": "GET",
      "sensitivity_level": "critical",
      "data_categories": ["PII", "financial"],
      "business_logic": "Returns authenticated user's profile with financial data",
      "owner_check": {
        "exists": true,
        "quality": "good",
        "code": "if user.id != current_user.id: return 403"
      },
      "dangerous_fields": ["ssn", "balance"],
      "requires_testing": {
        "misconfig": true,
        "auth": true,
        "data_exposure": true,
        "idor": true,
        "injection": false,
        "rate_limiting": false
      },
      "injection_candidates": [],
      "attack_scenarios": [
        "Bypass owner check to read other users' SSN/balance",
        "Receive SSN/balance in response (data exposure)"
      ],
      "estimated_risk": "critical"
    },
    {
      "path": "/api/users/:id/transfer",
      "method": "POST",
      "sensitivity_level": "critical",
      "data_categories": ["financial"],
      "business_logic": "Transfers money from one user to another",
      "owner_check": {
        "exists": false,
        "quality": "N/A",
        "risk": "CRITICAL - No owner check, anyone can transfer from anyone"
      },
      "dangerous_fields": [],
      "requires_testing": {
        "misconfig": true,
        "auth": true,
        "data_exposure": false,
        "idor": true,
        "injection": true,
        "rate_limiting": true
      },
      "injection_candidates": ["amount", "recipient_id"],
      "attack_scenarios": [
        "IDOR: Transfer from other users without permission",
        "Amount injection: SQL injection in amount parameter",
        "Recipient ID injection: Transfer to attacker's account"
      ],
      "estimated_risk": "critical"
    },
    {
      "path": "/api/products",
      "method": "GET",
      "sensitivity_level": "low",
      "data_categories": ["public"],
      "business_logic": "Search products by name",
      "owner_check": null,
      "dangerous_fields": [],
      "requires_testing": {
        "misconfig": true,
        "auth": false,
        "data_exposure": false,
        "idor": false,
        "injection": true,
        "rate_limiting": false
      },
      "injection_candidates": ["search"],
      "attack_scenarios": [
        "SQL injection: ' OR '1'='1 in search parameter"
      ],
      "estimated_risk": "high"
    }
  ],
  "global_insights": {
    "critical_endpoints": 2,
    "data_flows": [
      {
        "from": "/api/users/:id",
        "to": "/api/users/:id/transfer",
        "dependency": "user_id",
        "risk": "Potential for IDOR chain"
      }
    ],
    "compliance_notes": [
      "SSN exposure in /api/users/:id violates GDPR/financial regulations",
      "Missing owner check in /api/users/:id/transfer could violate PCI-DSS"
    ]
  }
}
```

### How Testers Use This

```python
# DataExposureTester
for endpoint in enhanced_endpoints:
    if endpoint.dangerous_fields:
        # Only look for fields flagged by LLM
        for dangerous_field in endpoint.dangerous_fields:
            if dangerous_field in response.json():
                finding = Finding(
                    title=f"Dangerous field exposed: {dangerous_field}",
                    description=f"This field shouldn't be returned by this endpoint",
                    severity="critical"
                )

# IDORTester
for endpoint in enhanced_endpoints:
    if endpoint.owner_check and endpoint.owner_check.quality == "good":
        # Owner check exists and looks correct
        # Test to see if it can be bypassed
        test_idor_bypass(endpoint)
    elif endpoint.owner_check is None:
        # NO owner check - definite IDOR risk
        finding = Finding(
            title="Missing Owner Check",
            description=f"{endpoint.business_logic} - no ownership verification",
            severity="critical"
        )

# InjectionTester
for endpoint in enhanced_endpoints:
    if endpoint.injection_candidates:
        # Only test parameters flagged as injectable
        for param in endpoint.injection_candidates:
            payloads = llm.generate_payloads(
                endpoint=endpoint,
                parameter=param,
                context=endpoint.attack_scenarios
            )
            for payload in payloads:
                test_injection(endpoint, param, payload)
```

---

## DECISION TREE: Should We Add This?

```
Does your SecureProbe codebase have:
├─ Complex business logic? (Yes)
│  └─ Add LLM layer → Better coverage
├─ 50+ endpoints? (Yes)
│  └─ Add LLM layer → Time savings
├─ Sensitive data (PII/payments)? (Yes)
│  └─ Add LLM layer → Compliance awareness
├─ Known false negatives? (?)
│  └─ If yes → LLM might help
└─ Unlimited LLM budget? (No)
   └─ Wait for Phase 5+, start with sensitivity-only
```

**Verdict:** **YES, but Phase 5+, start with sensitivity classification only**

---

## SUMMARY

### Concept: LLM Parameter Extraction Layer
- **Purpose:** Understand business logic before testing
- **Implementation:** 3 passes (endpoint analysis, data flows, threat modeling)
- **Cost:** $0.01 - $0.10 per run
- **Time saved:** 5-15 minutes per run (by skipping unnecessary tests)
- **Risk:** Medium (hallucination, false negatives if we skip tests)

### When to Add
- Phase 5+ (after Phase 4 complete and stable)
- Start with sensitivity classification (low risk)
- Expand to parameter extraction (medium risk)
- Add data flows analysis (high risk)

### Key Challenges
1. Hallucination (LLM misunderstands code)
2. Non-determinism (different runs, different results)
3. Security (code is sent to Anthropic)
4. False negatives (if we skip tests based on LLM, we miss vulns)

### Biggest Win
**Context-aware testing:** Testers know exactly what to test and how, instead of blindly throwing payloads at every endpoint.
