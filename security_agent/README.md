# Security AgentX Suite

[![GitLab Duo](https://img.shields.io/badge/GitLab-Duo_Custom_Agents-blue.svg)](https://docs.gitlab.com/ee/user/gitlab_duo/)
[![Security Automation](https://img.shields.io/badge/Automation-Security_AgentX-success.svg)](#)

This repository contains a security-focused multi-agent automation setup for GitLab workflows.

It includes specialized agents for vulnerability scanning, threat modeling, secret detection, compliance checking, dependency auditing, and incident response — all ending with the AgentX designation.

## Components

The suite uses GitLab's agent framework with `agents/`, `skills/`, and `flows/` folders.

### Agents
1. **Vulnerability Scanner AgentX**: performs deep static analysis for OWASP vulnerabilities and CWE weaknesses.
2. **Threat Modeler AgentX**: performs STRIDE threat modeling on data flows and trust boundaries.
3. **Secret Detector AgentX**: detects hardcoded secrets, API keys, tokens, and credentials.
4. **Compliance Checker AgentX**: verifies code against OWASP ASVS and security policies.
5. **Dependency Auditor AgentX**: audits dependencies for CVEs, license issues, and supply chain risks.
6. **Incident Responder AgentX**: analyzes security incidents and generates emergency hotfix MRs.

### Flows
- **Full Security Audit AgentX**: vulnerability scan -> secret detection -> threat model -> compliance check.
- **Vulnerability to Fix AgentX**: vulnerability analysis -> remediation commit -> merge request.
- **MR Security Gate AgentX**: security scan -> secret scan -> pass/fail verdict.
- **Incident Response AgentX**: incident analysis -> hotfix generation -> merge request.

## Repository Layout

```text
agents/
flows/
skills/
test-app/
```

## Quick Start

1. Configure your GitLab custom agents from files in `agents/`.
2. Configure orchestration from files in `flows/`.
3. Use slash-command skills from `skills/` to invoke specific automations.
4. Use `test-app/` only for scanner testing and demos.

## Documentation

See `AGENTS.md` for the full suite overview and component responsibilities.
