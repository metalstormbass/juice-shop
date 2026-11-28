# SCA fix advice on pull requests

Open or update a pull request from a branch in this repository. Grype scans the checked-out Juice Shop source for dependency vulnerabilities using manifests and lockfiles. An AI agent reviews selected findings and posts **one comment on the same PR** with suggested fixes and checks to run. Later runs update that comment.

```mermaid
flowchart LR
    PR[Open or update a PR] --> Scan[Grype scans source dependencies]
    Scan --> Build[Check the Docker build and compare base findings]
    Build --> Triage[AI reviews findings and suggests fixes]
    Triage --> Comment[Bot updates the PR comment]
```

## Turn it on

1. Merge both workflow files into the default branch. [Grype scan](../../.github/workflows/grype.yml) · [SCA pull request review](../../.github/workflows/sca-pr.yml)
2. In **Settings → Secrets and variables → Actions**, add the repository secret `OPENAI_API_KEY`.
3. Open, reopen, or push a commit to a PR from a branch in this repository. Look for the **Grype SCA fix review** comment.

## Read the results

| Where | What you’ll find |
| --- | --- |
| **PR comment** | The affected package and version, severity, application context, suggested fixes, and checks to run before accepting a change. |
| **Grype scan** run | Raw and normalized scan artifacts and a summary. The workflow compares dependencies found in the proposed source tree with those found in the PR base. When the scan metadata differs, PR attribution is **UNKNOWN**. |
| **SCA pull request review** run | The **sca-ai-review** artifact with the full assessment, dependency and lockfile evidence, import references, and remediation options. |

The bot checks that the PR still points to the scanned commit before posting. Fork PRs get the Grype scan and artifacts. The AI job and comment run only for same-repository PRs. All execution runs in GitHub Actions on PR events.

## Optional settings

Set these repository Actions variables to change the defaults.

| Variable | Default | What it controls |
| --- | --- | --- |
| `SCA_AI_SEVERITY` | `high` | Minimum Grype severity reviewed by AI |
| `SCA_AI_LIMIT` | `5` | Maximum findings per PR run, from 1 to 10 |
| `SCA_AI_MODEL` | `gpt-4.1-mini` | OpenAI model used for triage |

## What to verify before applying a fix

The agent uses npm inventory, static imports, and deployment metadata. It can suggest updating the dependency or its parent, replacing or removing it, defensive hardening, or asking for human review. Concrete candidate versions come from Grype. Use the suggested checks to verify compatibility and confirm the fix yourself. The bot posts advice only. It makes no commits and runs no candidate builds or tests. Grype keeps its existing `fail-build: false` setting.

Grype scans dependencies identifiable from the checkout. After the scan job finishes, a separate Docker build checks that the proposed image builds. The build receives no OpenAI key. The AI step reads bounded evidence from the scanned Git commit, sends no raw application source, and has no application execution tool. A separate publisher job has permission to comment on the PR.
