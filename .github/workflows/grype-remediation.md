# Grype dependency remediation

[The workflow](grype-remediation.yml) runs on demand from the repository’s default
branch. In GitHub, open **Actions → Grype dependency remediation → Run workflow**.
It scans the dispatched commit and opens a pull request for each critical npm
finding that passes all remediation checks.

## 1. Scan source dependencies

- A clean checkout goes to Grype v0.121.3 as a directory. Grype catalogs source
  dependencies using npm lockfiles present in the checkout. The workflow
  does not build or scan a container image.
- Grype emits JSON and does not fail the scan solely because of advisory severity.
  The workflow selects Critical matches with npm package type, including
  development and transitive dependencies. It groups matches by advisory ID and
  package name and combines the affected and fixed versions.
- The run summary shows the number of groups. An empty result ends the run
  successfully. Each group gets its own validation job from a clean checkout,
  with at most four jobs running in parallel. A failed job does not cancel its
  siblings.

## 2. Triage and prepare a fix

The first read-only Codex agent receives the advisory ID, data source,
description, package, affected versions, and Grype’s listed fixes. It inspects
the repository for:

- Direct and transitive dependency paths and where the package is used.
- Runtime, build, or development usage and the relevant call sites.
- Whether the affected functionality is reachable and which conditions would
  need to hold for exposure.
- The strength of the exposure evidence and what remains uncertain.
- The smallest plausible Grype-listed fixed version that can be tried as a
  direct pin or transitive override. The agent treats each finding as a
  production security issue. Uncertain reachability and parent dependency
  ranges are recorded for context. Both agents ignore training challenge behavior.

The agent returns a fix decision, a candidate version, and evidence with file
and line references. Its analysis is defensive and excludes payloads, exploit
code, and reproduction steps. If no listed fix can be tried as a dependency-only
update, the agent explains the blocker and the workflow stops that finding.

The workflow requires an exact numeric version listed by Grype. In each npm
project with a matching affected lockfile entry, it pins a direct dependency or
adds an npm override for a transitive dependency. When both a direct pin and a
nested fix are needed, the override references the direct pin. A conflicting
existing override requires manual review. npm regenerates the affected lockfiles
with lifecycle scripts disabled. Projects without a lockfile are skipped.
When no matching project can be updated, no PR is produced.

## 3. Validate the actual patch

1. **Rescan.** Grype scans the updated source with the same scanner version.
   If it still reports the same advisory ID for the npm package, that candidate
   cannot proceed.
2. **Independent review.** A second read-only Codex agent inspects the actual
   manifest and lockfile diff alongside the application’s call sites, build and
   runtime requirements, and relevant test coverage. It evaluates compatibility
   with supported production usage and flags material risks that remain
   unresolved. The parent’s declared range is informational only. The agent
   returns a compatibility decision and supporting evidence.
   A rejected update ends that candidate.
3. **Build and tests.** The workflow restricts the diff to the root and frontend
   npm manifests and lockfiles. It runs npm ci at the root, whose postinstall
   script installs the frontend dependencies, followed by npm run build,
   npm run lint, and npm test. The npm test command covers frontend, server,
   and API tests. It then compares the final tracked diff with the
   reviewed patch. Every check must pass before the patch and evidence can be
   uploaded for publication.

The rescan verifies the target advisory against the updated source dependency
inventory. The compatibility review and tests provide evidence for the covered
behavior. Container analysis, Cypress E2E, the challenge Refactoring Safety Net, and exhaustive runtime coverage are
outside this workflow’s verification.

## 4. Open the pull request

- Only the publisher has GitHub contents and pull-request write permissions.
  It downloads successful validation artifacts from the run, even when another
  finding’s validation job failed.
- The publisher rechecks the default branch tip and stops if it moved. It applies
  each patch to the scanned commit, enforces the dependency-file scope and file
  modes, and creates a DCO-signed commit.
- Each advisory and package pair gets a stable branch. An open PR from that
  branch is reused. An existing branch without an open PR is reused only when
  it contains the equivalent patch on the scanned commit.
- The PR contains the advisory and affected versions, the first agent’s triage
  evidence, the second agent’s compatibility evidence, the verification checks
  that passed, and a link to the workflow run. A maintainer can review and merge
  it through the normal PR process.

## Repository settings

GitHub Actions must be enabled. Both agent steps use the repository
`OPENAI_API_KEY` Actions secret. The repository setting **Allow GitHub Actions
to create and approve pull requests** must be enabled for publication. The
workflow requests write access only in its publishing job.
