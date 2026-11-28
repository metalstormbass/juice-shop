# Grype remediation workflows

Run **Grype dependency remediation** to scan source dependencies and propose the conventional dependency update. The alternative workflow starts automatically for each unsuccessful finding artifact when the conventional workflow completes. Each finding gets an isolated job and independent attempt history. Both workflows run from the repository default branch. Set the `OPENAI_API_KEY` Actions secret.

## Flow

```mermaid
flowchart TD
  A[Run conventional Grype scan] --> B[Group critical npm findings]
  B --> C[Agent checks reachability and proposes listed fix]
  C --> D[Apply candidate and rescan]
  D --> E[Independent compatibility review]
  E --> F[Install, build, lint and test]
  F --> G[Open one PR per passing finding]
  C -. no fix .-> H[Run alternative remediation]
  E -. rejected .-> H
  F -. failed .-> H
  H --> I[Investigate prior attempts, graph and test evidence]
  I --> J[Agent tries up to three focused alternatives]
  J --> K[Full Grype rescan]
  K --> L[Independent security and compatibility review]
  L --> M[Install, build, lint and test]
  M --> N[Upload candidate for human PR review]
```

## Conventional workflow

The conventional workflow scans the checked out source tree with Grype. It groups critical npm matches by advisory and package. A read-only agent checks dependency paths, application call sites, runtime exposure, and fixed versions listed by Grype. The workflow tries a direct pin or npm override, rescans for the target advisory, and asks a second read-only agent to review production compatibility. Passing candidates must install, build, lint, and pass `npm test`. The publisher opens one PR per candidate with both agents’ evidence. It never merges PRs.

## Alternative workflow

Run **Grype alternative remediation** from Actions and provide the finding JSON, initial triage and attempted changes, reviewer feedback, dependency paths, and prior test results. The remediation agent independently verifies the evidence and can change application code, dependencies, configuration, or tests. It considers alternative versions and overrides, parent upgrades, refactoring, removal or replacement, authoritative backports, and controls that remove exploitation prerequisites. It gets at most three attempts and must record the outcome of each. Tests cannot be weakened and findings cannot be suppressed.

A remediation must clear the target advisory in a complete Grype source rescan. A mitigation may retain the finding only when the report says `Disposition: mitigated` and documents reduced exploitability and residual risk. Both require an independent review, dependency installation, build, lint, and passing `npm test`. Validated alternative candidates are opened as PRs. Mitigation-only candidates are drafts and require human review before merge. The workflow uploads the patch, report, review, and structured result. Findings exhausted without a validated candidate are retained in the original outcome artifact for escalation. A mitigated finding must be reported as mitigated, with remaining exploitability and residual risk stated clearly.

The report records root cause, alternatives and tradeoffs, selected strategy, changes, validation evidence, remaining findings, residual risk, and disposition. The separate reviewer verifies the candidate against application source and tests.

## Checks and limits

`npm test` covers frontend, server, and API suites. These workflows do not run Cypress E2E, production container scans, or every supported Node version. Alternative candidates need those additional checks when their change affects those surfaces. Grype reports the full scan in the workflow artifacts, including vulnerabilities outside the target finding.

GitHub Actions must be enabled. The conventional publisher needs the repository setting that allows Actions to create pull requests. Alternative jobs use read-only repository permissions and publish artifacts only.
