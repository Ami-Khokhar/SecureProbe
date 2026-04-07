# Security AgentX Suite

This repository contains a security-focused multi-agent automation setup for GitLab workflows.

## The AgentX Team

| Agent | Purpose | Typical Trigger |
|---|---|---|
| **Vulnerability Scanner AgentX** | Performs deep static analysis for OWASP Top 10 vulnerabilities and CWE-classified weaknesses. | Security review on MR |
| **Threat Modeler AgentX** | Performs STRIDE threat modeling on MR changes, identifying attack surfaces and trust boundaries. | Threat model request on MR |
| **Secret Detector AgentX** | Detects hardcoded secrets, API keys, tokens, and credentials across repositories and MRs. | Secret scan request |
| **Compliance Checker AgentX** | Verifies code against OWASP ASVS, CIS Benchmarks, and security policies. | Compliance review request |
| **Dependency Auditor AgentX** | Audits dependencies for CVEs, outdated packages, license issues, and supply chain risks. | Dependency review request |
| **Incident Responder AgentX** | Analyzes security incidents, assesses blast radius, and generates hotfix MRs. | Security incident issue |

## Orchestrated Flows

| Flow | Purpose |
|---|---|
| **Full Security Audit AgentX** | Runs vulnerability scan, secret detection, threat model, and compliance check in sequence. |
| **Vulnerability to Fix AgentX** | Analyzes a security vulnerability issue and produces a remediation MR. |
| **MR Security Gate AgentX** | Scans MR for vulnerabilities and secrets, then produces a pass/fail security verdict. |
| **Incident Response AgentX** | Analyzes a security incident and generates an emergency hotfix MR. |

## Repository Structure

```text
agents/
flows/
skills/
test-app/
```

## Skills

Skills are slash-command entry points that describe how to invoke each agent or flow with clear expectations.

## Test App

`test-app/` is an intentionally insecure sample app for scanner validation and training workflows.

Do not use the test app code in production.
