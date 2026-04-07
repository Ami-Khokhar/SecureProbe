---
name: full-security-audit-agentx
description: Run the full orchestrated security audit flow with vulnerability scan, secret detection, threat model, and compliance check
slash-command: enabled
---

## Full Security Audit AgentX

Use this flow skill to execute the end-to-end security audit pipeline on a merge request.

### What this runs
1. Vulnerability scan for OWASP Top 10 and CWE patterns
2. Secret detection for hardcoded credentials and API keys
3. STRIDE threat modeling on data flows and trust boundaries
4. Compliance check against OWASP ASVS controls

### Usage
```text
/full-security-audit-agentx
```
