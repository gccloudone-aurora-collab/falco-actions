# Ghost-Based Sensors (GBS)

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/ghost-based-sensors)](./LICENSE)
[![Test Container Configuration](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/test-container-configuration.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/test-container-configuration.yaml)
[![Test Live Mode](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/test-live-mode.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/test-live-mode.yaml)

Ghost-Based Sensors monitors GitHub Actions runners. Its reports can show which processes ran, which files they wrote and where they connected.

Use [`/start`](./start) and [`/stop`](./stop) around your workflow steps. In `live` mode, [Falco](https://github.com/falcosecurity/falco) evaluates rules as the job runs. In `analyze` mode, [Strato Core](https://github.com/gccloudone-aurora-collab/strato-core) captures system calls with eBPF for [`/analyze`](./analyze) to replay against [Falco rules](./rules/README.md).

Add [`/protect`](./protect) after checkout to enforce a Tetragon policy while the job runs. It works on its own or alongside `live` monitoring or `analyze` capture.

```mermaid
flowchart TD
    A[Start Monitoring] --> P[Optional protection after checkout]
    P --> B[Execute Workflow]
    B --> C[Stop Monitoring]
    C --> D[Analyze Captured Activity]
    D --> E[Security Report]
```

## Block disallowed operations

```yaml
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: gccloudone-aurora-collab/ghost-based-sensors/protect@main
      - run: git status --short
```

The [bundled policy](./protect/policy.yaml) denies selected file opens in the runner worker's process tree. It covers workflow YAML writes, access to checkout Git configuration outside Git, and process environment and memory files. The action checks enforcement before returning and cleans up automatically at the end of the job. By default, an intervention fails the job even when the command handles the error.

See the [protection guide](./protect/README.md) for custom Tetragon policies, runner requirements, coverage limits and how to keep Falco replay. Existing Falco rule files stay with `/start` and `/analyze`.

## Example workflows

See [ghost-based-sensors-demo](https://github.com/gccloudone-aurora-collab/ghost-based-sensors-demo) for examples of integrating GBS into CI/CD workflows.

## Acknowledgements

Ghost-Based Sensors is an independent fork of [Falco Actions](https://github.com/falcosecurity/falco-actions) by The Falco Authors. GC Cloud One adapted the original actions and documentation for GBS and maintains the project under the [Apache License 2.0](./LICENSE).

## Releases

GBS versions `start`, `stop`, `analyze` and `protect` together. Choose the same
[release](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/releases)
for every GBS step. For example, once v1.0.0 is published, use
`gccloudone-aurora-collab/ghost-based-sensors/start@v1.0.0` and
`gccloudone-aurora-collab/ghost-based-sensors/stop@v1.0.0`.

Use [Conventional Commits](https://www.conventionalcommits.org/) for commits
on `main`. When squash merging, keep the prefix in the final commit title.

| Example commit | Version change after v1.0.0 |
| --- | --- |
| `fix(analyze): report outbound IP addresses` | Patch |
| `feat(protect): support custom policies` | Minor |
| `feat(start)!: remove the legacy capture input` | Major |

A `BREAKING CHANGE:` footer also signals a major change. Routine `docs:` and
`chore:` commits alone do not start a release.

On pushes to `main`, [Release Please](./.github/workflows/release-please.yaml)
opens or updates a release PR with the proposed changelog, `version.txt` and
release manifest. The first release starts at v1.0.0 and includes changes after
the GBS rebrand. Review the notes and merge the release PR to publish the
GitHub Release and its exact version tag. To retry, run **Release Please**
manually on `main`.

The workflow uses the built-in `GITHUB_TOKEN`. Under **Settings → Actions →
General → Workflow permissions**, enable **Allow GitHub Actions to create and
approve pull requests**. The workflow does not approve or merge its own PRs.
