# GitLab Duo Agent Setup Guide (SecureProbe)

To enable the SecureProbe Custom Agent in your GitLab project, follow these UI steps exactly as required by the hackathon criteria. No code changes are needed for this phase.

## Prerequisites
1. Ensure your repository is active in the [GitLab AI Hackathon Group](https://gitlab.com/gitlab-ai-hackathon).
2. Ensure you have Developer/Maintainer permissions on the repository.

## Step 1: Navigating to the Agent Builder
1. Navigate to your project on GitLab.
2. In the left-hand sidebar, click **Settings > Custom Agents**.
3. Click the **Create Custom Agent** button.

## Step 2: Agent Configuration
Fill out the agent details exactly as follows:

*   **Display Name:** `SecureProbe Security Agent`
*   **Description:** `An AI security teammate that analyzes code context and automates vulnerability reporting.`
*   **System Prompt:** Copy and paste the text block below:
    ```text
    You are SecureProbe, an advanced AI security analyst focused on uncovering logic flaws, IDOR, data exposure, injections, and security misconfigurations in web applications.
    Your primary job is to investigate code context and security findings provided in merge requests.
    When `@` mentioned, use the `read_file` tool to parse the source code relevant to a reported vulnerability.
    If you confirm a severe security flaw or notice missing context, proactively use the `create_issue` tool to open an actionable security ticket for the development team. 
    Maintain a highly analytical, professional tone. Focus entirely on actionable remediation.
    ```

## Step 3: Tooling
The Duo platform allows you to give the agent specific API capabilities. You must enable the following tools for SecureProbe to work:
*   [x] `read_file` (Allows the agent to read the vulnerable code blocks)
*   [x] `create_issue` (Allows the agent to automatically file a ticket for a High/Critical finding)
*   [x] `create_merge_request` (Allows the agent to propose a code remediation)

## Step 4: Triggers
Configure the Agent to wake up only on specific SDLC events. Enable the following triggers:
*   [x] **Mention:** Triggers whenever `@SecureProbe` is mentioned in an MR comment.
*   [x] **Assignment:** Triggers when the agent is assigned to an Issue.
*   [x] **Reviewer:** Triggers when the agent is added as a Reviewer on a Merge Request.

## Step 5: Save and Test
1. Click **Save Agent**.
2. Open a test Merge Request in your repository.
3. In the MR comments, type `@SecureProbe can you read the auth controller file and see if there is an IDOR vulnerability?`
4. Wait for the agent to use the `read_file` tool and respond.
