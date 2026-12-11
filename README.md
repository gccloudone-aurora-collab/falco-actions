# Runner Security Actions

_The GC Cloud One variant of Falco Actions._

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/falco-actions)](./LICENSE)
[![Test Container Configuration](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml)
[![Test Live Mode](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml)

Runtime security monitoring and forensic analysis for GitHub Actions. Using [Falco](https://github.com/falcosecurity/falco) and [Strato Core](https://github.com/gccloudone-aurora-collab/strato-core), these actions capture system activity using modern eBPF, evaluate security rules, and generate forensic reports of activity observed during CI/CD workflows.

**Monitor. Detect. Investigate.**

```mermaid
flowchart TD
    A[Start Monitoring] --> B[Execute Workflow]
    B --> C[Stop Monitoring]
    C --> D[Analyze Captured Activity]
    D --> E[Security Report]
```

## Deployment Example

See [Ghost Based Sensors](https://github.com/gccloudone-aurora-collab/ghost-based-sensors) for an example of integrating Runner Security Actions into CI/CD workflows.
