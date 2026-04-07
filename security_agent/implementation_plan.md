# Create Security AgentX Agents & Flows

Create all 6 agents and 4 flows on the GitLab project via the UI.

## Proposed Changes

### Agents (via Automate → Agents → New agent)

For each agent: fill in **Name**, **Description**, **System Prompt**, select **Tools**, set visibility to **Public**, then click **Create agent**.

| # | Agent | Tools |
|---|---|---|
| 1 | Vulnerability Scanner AgentX | get_repository_file, list_repository_tree, gitlab_blob_search, create_issue_note, create_merge_request_note, create_issue, get_merge_request, list_merge_request_diffs |
| 2 | Threat Modeler AgentX | get_merge_request, list_merge_request_diffs, get_repository_file, list_repository_tree, gitlab_blob_search, create_merge_request_note, get_commit_diff |
| 3 | Secret Detector AgentX | get_repository_file, list_repository_tree, gitlab_blob_search, create_issue_note, create_merge_request_note, get_merge_request, list_merge_request_diffs, get_commit_diff |
| 4 | Compliance Checker AgentX | get_merge_request, list_merge_request_diffs, get_repository_file, list_repository_tree, gitlab_blob_search, create_merge_request_note, get_commit_diff |
| 5 | Dependency Auditor AgentX | get_repository_file, list_repository_tree, gitlab_blob_search, create_issue_note, create_merge_request_note, get_merge_request, list_merge_request_diffs, get_project |
| 6 | Incident Responder AgentX | get_issue, list_issues, get_repository_file, list_repository_tree, gitlab_blob_search, create_commit, create_merge_request, create_issue_note, update_issue, get_merge_request, list_merge_request_diffs, create_merge_request_note, get_project |

### Flows (via Automate → Flows → New flow)

For each flow: fill in **Name**, **Description**, paste **Definition YAML**, set visibility to **Public**, then click **Create flow**.

| # | Flow | Components |
|---|---|---|
| 1 | Full Security Audit AgentX | vulnerability_scanner_agentx → secret_detector_agentx → threat_modeler_agentx → compliance_checker_agentx |
| 2 | Vulnerability to Fix AgentX | vulnerability_analyzer_agentx → remediation_generator_agentx |
| 3 | MR Security Gate AgentX | security_scanner_agentx → secret_scanner_agentx → verdict_agentx |
| 4 | Incident Response AgentX | incident_analyzer_agentx → hotfix_generator_agentx |

## Approach

Since there is **no REST API** for creating GitLab Duo agents/flows, use the browser to:

1. Navigate to the project's **Automate → Agents** page
2. Create each agent one by one (filling in name, description, system prompt, tools)
3. Navigate to **Automate → Flows** page
4. Create each flow one by one (filling in name, description, YAML definition)
5. Enable all agents/flows on the project

> [!IMPORTANT]
> You need to be **logged in** to GitLab with sufficient permissions (Maintainer or Owner) on this project. If you're not logged in, you'll need to log in first.

## Verification Plan

### Manual Verification
- After creation, visit **Automate → Agents** and confirm all 6 agents are listed
- Visit **Automate → Flows** and confirm all 4 flows are listed
- Check that each agent/flow shows as **Public** visibility
- Verify each agent has the correct tools assigned
