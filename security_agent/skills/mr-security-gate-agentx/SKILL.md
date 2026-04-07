---
name: mr-security-gate-agentx
description: Run the MR security gate flow to produce a pass/fail security verdict
slash-command: enabled
---

## MR Security Gate AgentX

Use this skill to run a security gate on a merge request, producing a pass/block/conditional verdict.

### Usage
```text
/mr-security-gate-agentx
```

### Outcome
- Vulnerability scan results
- Secret detection results
- Final security gate verdict (PASSED / BLOCKED / CONDITIONAL)
