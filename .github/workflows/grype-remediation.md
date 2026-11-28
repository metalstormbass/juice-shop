# Grype remediation workflows

Run **Grype dependency remediation** to scan source dependencies and propose the conventional dependency update. The alternative workflow starts automatically for each unsuccessful finding artifact when the conventional workflow completes. Each finding gets an isolated job and independent attempt history. Both workflows run from the repository default branch. Agents use the configured Codex action and `OPENAI_API_KEY` secret. Set the `OPENAI_API_KEY` Actions secret.

## Flow

```mermaid
flowchart TD
  A[Grype CLI scans source and lockfiles] --> B[Group critical npm findings]
  B --> C[Codex triage agent, read only]
  C -->|Prompt: trace dependency use, reachability, exposure, listed fixes| D[Tools: repository source, manifests, lockfiles, shell]
  D --> E[Candidate dependency update]
  E --> F[Grype rescan and npm install, build, lint, tests]
  F --> G[Codex compatibility reviewer, read only]
  G -->|Prompt: inspect diff, runtime behavior, compatibility and test evidence| H{Review and checks pass?}
  H -->|Yes| I[Publisher opens conventional PR]
  H -->|No| J[Structured per finding failure artifact]
  B -->|No scanner fix| J
  J --> K[Codex alternative remediation agent, workspace write]
  K -->|Prompt: diagnose failure, investigate strategies, try up to three fixes| L[Tools: source, dependency graph, shell, package registry, tests]
  L --> M[Complete Grype rescan and install, build, lint, tests]
  M --> N[Separate Codex reviewer, read only]
  N -->|Prompt: verify security effect, functionality, regressions and residual risk| O{Validation passes?}
  O -->|Yes| P[Publisher opens PR; mitigation is draft]
  O -->|No or attempts exhausted| Q[Escalation artifact for human review]
```

## Conventional workflow

The conventional workflow scans the checked out source tree with Grype. It groups critical npm matches by advisory and package. A read-only agent checks dependency paths, application call sites, runtime exposure, and fixed versions listed by Grype. The workflow tries a direct pin or npm override, rescans for the target advisory, and asks a second read-only agent to review production compatibility. Passing candidates must install, build, lint, and pass `npm test`. The publisher opens one PR per candidate with both agents’ evidence. It never merges PRs.

## Alternative workflow

The completed conventional workflow automatically hands each unsuccessful finding artifact to its own isolated alternative job. The remediation agent independently verifies the evidence and can change application code, dependencies, configuration, or tests. It considers alternative versions and overrides, parent upgrades, refactoring, removal or replacement, authoritative backports, and controls that remove exploitation prerequisites. It gets at most three attempts and must record the outcome of each. Tests cannot be weakened and findings cannot be suppressed.

A remediation must clear the target advisory in a complete Grype source rescan. A mitigation may retain the finding only when the report says `Disposition: mitigated` and documents reduced exploitability and residual risk. Both require an independent review, dependency installation, build, lint, and passing `npm test`. Validated alternative candidates are opened as PRs. Mitigation-only candidates are drafts and require human review before merge. Each run preserves structured outcomes, attempt reports, review evidence, and escalation or candidate artifacts. Findings exhausted without a validated candidate are retained in the original outcome artifact for escalation. A mitigated finding must be reported as mitigated, with remaining exploitability and residual risk stated clearly.

The report records root cause, alternatives and tradeoffs, selected strategy, changes, validation evidence, remaining findings, residual risk, and disposition. The separate reviewer verifies the candidate against application source and tests.

## Checks and limits

`npm test` covers frontend, server, and API suites. These workflows do not run Cypress E2E, production container scans, or every supported Node version. Alternative candidates need those additional checks when their change affects those surfaces. Grype reports the full scan in the workflow artifacts, including vulnerabilities outside the target finding.

GitHub Actions must be enabled. The conventional publisher needs the repository setting that allows Actions to create pull requests. Alternative remediation jobs have read-only GitHub token permissions. A separate publisher job creates PRs only after review and required checks pass.
