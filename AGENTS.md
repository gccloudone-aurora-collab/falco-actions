# Agent development instructions

## GitHub issue management

GitHub Issues is the authoritative backlog for actionable bugs, features,
regressions, security concerns and technical debt. Maintain it proactively
during development; routine issue creation, updates and linking do not
require a separate request or confirmation.

### Before starting

- Review relevant open issues and pull requests; reuse existing issues rather
  than creating duplicates.
- Create an issue for substantial untracked implementation work. Include
  context, priority, existing appropriate labels and measurable acceptance
  criteria.
- Keep work within the requested scope; avoid speculative or trivial issues.

### During development

- Track newly discovered actionable problems and out-of-scope follow-ups.
- Update existing issues when findings materially change their scope.
- Cross-reference related work in Ghost Based Sensors and Strato Core.
  Do not create issues in the demo repository unless requested.
- Never publish credentials, secrets, sensitive capture data or confidential
  information in issues or pull requests.

### Pull requests and completion

- Use a standalone `Closes #123` line in the PR description when the PR fully
  resolves an issue, or `Refs #123` for partial work.
- Cross-repository references must use a qualified name, for example
  `Refs gccloudone-aurora-collab/strato-core#15`.
- Put each reference on its own line outside code blocks or HTML comments.
- Include test results, remaining work and limitations in the PR description.
- Do not manually close implementation issues before verified changes merge.
  Let GitHub close them on merge to the default branch.
- Do not merge pull requests without explicit authorization.
- Before reporting completion, verify acceptance criteria and issue links,
  track remaining actionable work, and summarize issues created or updated.
- If issue access is unavailable, disclose the blocker instead of silently
  skipping issue management.

Recognized Renovate and Release Please automation is exempt from the PR
issue-link check; human-authored maintenance PRs are not automatically exempt.

## Issue-link check rollout

After merging the issue-tracking workflow, run it on a pull request with a
valid issue reference. In the repository's branch ruleset or branch protection
for the default branch, require the **Issue Tracking** job check from GitHub
Actions, retaining all existing required checks. Verify automatic closure of
linked issues is enabled under repository settings. Do not require the check
before it has successfully run. This check enforces workflow hygiene, not
a security boundary or proof that acceptance criteria have been satisfied.
