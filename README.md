# Runner Security Actions

_The GC Cloud One variant of Falco Actions._

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/falco-actions)](./LICENSE)
[![Test Container Configuration](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml)
[![Test Live Mode](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml)

Runtime security monitoring and forensic analysis for GitHub Actions. Using [Falco](https://github.com/falcosecurity/falco) and [Strato Core](https://github.com/gccloudone-aurora-collab/strato-core), these actions capture system activity using modern eBPF, evaluate security rules, and generate forensic reports of activity observed during CI/CD workflows.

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
      - uses: gccloudone-aurora-collab/falco-actions/protect@main
      - run: git status --short
```

The [bundled policy](./protect/policy.yaml) denies selected file opens in the runner worker's process tree. It covers workflow YAML writes, access to checkout Git configuration outside Git, and process environment and memory files. The action checks enforcement before returning and cleans up automatically at the end of the job. By default, an intervention fails the job even when the command handles the error.

See the [protection guide](./protect/README.md) for custom Tetragon policies, runner requirements, coverage limits and how to keep Falco replay. Existing Falco rule files stay with `/start` and `/analyze`.

## Deployment Example

See [Ghost Based Sensors](https://github.com/gccloudone-aurora-collab/ghost-based-sensors) for an example of integrating Runner Security Actions into CI/CD workflows.
