# Falco Actions

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/falco-actions)](./LICENSE)
[![Test Container Configuration](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml)
[![Test Live Mode](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml)

Runtime security monitoring and forensic analysis for GitHub Actions workflows.

Falco Actions observes activity on Linux runners to help identify suspicious behavior, unexpected system changes and potential software supply chain attacks during CI/CD execution.

This repository is a downstream distribution of [falcosecurity/falco-actions](https://github.com/falcosecurity/falco-actions), with configurable container engines, modern eBPF capture, digest-aware image selection and independent diagnostic logging. It uses the official Falco distribution and our separately maintained [Sysdig modern eBPF image](https://github.com/gccloudone-aurora-collab/sysdig-modern-bpf).

[Ghost Based Sensors](https://github.com/gccloudone-aurora-collab/ghost-based-sensors) provides a downstream example of integrating these actions into CI/CD workflows.

## Architecture

| Component | Responsibility | Default container |
| --- | --- | --- |
| Falco | Rule-based live detection and offline analysis | `falcosecurity/falco:0.45.2` |
| Sysdig | System activity capture and evidence extraction | `ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf:latest` |
| Falco Actions | Sensor lifecycle, capture transfer and reporting | Three composite actions |

The actions support two operating modes:

| Mode | Capture and detection | Best suited for |
| --- | --- | --- |
| Live | Falco monitors the runner directly using modern eBPF | Runtime detection and a job-level security summary |
| Analyze | Sysdig records a SCAP capture; Falco evaluates the recording in a separate job | Detailed forensic analysis, evidence extraction and customized reports |

These are monitoring and detection tools, not automatic attack prevention or workload isolation mechanisms.

## Requirements

- A Linux runner with Docker, suitable privileges and kernel support for modern eBPF.
- Bash, `jq`, Python 3 and the ability to install the reporting dependencies.
- Access to the selected container registries. Authenticate before starting the actions if using private images.
- `contents: read` for checkout and `actions: read` for best-effort correlation of captured events with workflow steps.

Container configuration tests cover `ubuntu-latest` and `ubuntu-24.04`. Compatibility with other runners, architectures and container versions must be validated separately. The default custom Sysdig image targets Linux AMD64.

## Quick start

The examples pin all three composite actions to the same modernization merge commit. Review and update the pin when adopting subsequent changes. Container repositories, versions and log levels can be overridden independently.

### Live mode

Falco starts before the monitored workload and evaluates events as they occur. Stop terminates the sensor and writes detected events to the GitHub Actions job summary when findings are present.

![Live mode architecture](media/github-falco-action-live-mode.png)

```yaml
name: Falco Live Monitoring
on:
  workflow_dispatch:

jobs:
  workload:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    steps:
      - name: Start Falco
        id: sensor
        uses: gccloudone-aurora-collab/falco-actions/start@1ea4e11ddfb66bcbb858d828a140ab892df5cf1c
        with:
          mode: live
          falco-image: falcosecurity/falco
          falco-version: '0.45.2'
          falco-log-level: 'info'
          falco-priority: 'debug'
          verbose: 'false'

      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false

      - name: Run workload
        run: echo 'Run your build or tests here'

      - name: Stop Falco
        if: ${{ always() && steps.sensor.outcome == 'success' }}
        uses: gccloudone-aurora-collab/falco-actions/stop@1ea4e11ddfb66bcbb858d828a140ab892df5cf1c
        with:
          mode: live
```

### Analyze mode

Sysdig records system activity on the monitored runner. Stop uploads the capture and executable hashes. A separate job downloads the evidence, replays the capture through Falco, extracts additional information with Sysdig and produces a security report.

![Analyze mode architecture](media/github-falco-action-analyze-mode.png)

```yaml
name: Falco Capture and Analysis
on:
  workflow_dispatch:

env:
  SYSDIG_IMAGE: ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf
  SYSDIG_VERSION: 'latest'
  SYSDIG_LOG_LEVEL: 'warning'
  FALCO_IMAGE: falcosecurity/falco
  FALCO_VERSION: '0.45.2'
  FALCO_LOG_LEVEL: 'info'
  FALCO_PRIORITY: 'debug'
  SENSOR_VERBOSE: 'false'

jobs:
  capture:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    outputs:
      sysdig-image-ref: ${{ steps.sensor.outputs.sysdig-image-ref }}
    steps:
      - name: Start Sysdig
        id: sensor
        uses: gccloudone-aurora-collab/falco-actions/start@1ea4e11ddfb66bcbb858d828a140ab892df5cf1c
        with:
          mode: analyze
          sysdig-image: ${{ env.SYSDIG_IMAGE }}
          sysdig-version: ${{ env.SYSDIG_VERSION }}
          sysdig-log-level: ${{ env.SYSDIG_LOG_LEVEL }}
          verbose: ${{ env.SENSOR_VERBOSE }}

      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false

      - name: Run workload
        run: echo 'Run your build or tests here'

      - name: Stop Sysdig
        if: ${{ always() && steps.sensor.outcome == 'success' }}
        uses: gccloudone-aurora-collab/falco-actions/stop@1ea4e11ddfb66bcbb858d828a140ab892df5cf1c
        with:
          mode: analyze
          sysdig-log-level: ${{ env.SYSDIG_LOG_LEVEL }}
          verbose: ${{ env.SENSOR_VERBOSE }}

  analyze:
    needs: capture
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false

      - name: Analyze capture
        uses: gccloudone-aurora-collab/falco-actions/analyze@1ea4e11ddfb66bcbb858d828a140ab892df5cf1c
        with:
          sysdig-image-ref: ${{ needs.capture.outputs.sysdig-image-ref }}
          sysdig-log-level: ${{ env.SYSDIG_LOG_LEVEL }}
          falco-image: ${{ env.FALCO_IMAGE }}
          falco-version: ${{ env.FALCO_VERSION }}
          falco-log-level: ${{ env.FALCO_LOG_LEVEL }}
          falco-priority: ${{ env.FALCO_PRIORITY }}
          extract-written-files: 'true'
          extract-hashes: 'true'
          extract-chisels: 'true'
          verbose: ${{ env.SENSOR_VERBOSE }}
```

The Stop action runs even if the workload fails, provided Start succeeded. The analysis job in this example runs only after the capture job succeeds. To analyze failed workloads, implement an explicit downstream condition and verify that capture artifacts are available.

## Configuration reference

All inputs are optional. Supply boolean-style values as strings (`'true'` or `'false'`). An explicitly empty value does not necessarily fall back to the action default.

| Input | Start | Stop | Analyze | Default / behavior |
| --- | :---: | :---: | :---: | --- |
| `mode` | Yes | Yes | — | `live`; use `analyze` for Sysdig capture |
| `sysdig-image` | Yes | Yes | Yes | `ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf`; Stop inherits capture unless overridden |
| `sysdig-version` | Yes | Yes | Yes | `latest`; Stop inherits capture unless overridden |
| `sysdig-image-ref` | Output | — | Yes | Empty; full immutable reference overrides Analyze image/version |
| `sysdig-log-level` | Yes | Yes | Yes | `warning`; see logging limitations below |
| `falco-image` | Yes | — | Yes | `falcosecurity/falco` |
| `falco-version` | Yes | — | Yes | `0.45.2` |
| `falco-log-level` | Yes | — | Yes | `info` |
| `falco-priority` | Yes | — | Yes | `debug` |
| `cicd-rules` | Yes | — | Yes | `true`; bundled CI/CD rules |
| `custom-rule-file` | Yes | — | Yes | Empty; custom Falco rule file |
| `config-file` | Yes | — | — | `src/syscall_ignore.config`; capture filtering |
| `filters-config` | — | — | Yes | `src/filters.config`; report extraction filters |
| `verbose` | Yes | Yes | Yes | `false`; action diagnostics |

Start uses Falco-specific inputs only in live mode and Sysdig-specific inputs only in analyze mode. Falco rule files are evaluated in live mode or during offline analysis, not during Sysdig capture. See the [Start](start/action.yaml), [Stop](stop/action.yaml) and [Analyze](analyze/action.yaml) definitions for authoritative defaults.

### Container images and versioning

Image inputs accept a repository **without** a tag or digest. Version inputs accept a tag or a complete `sha256:` digest.

```yaml
with:
  sysdig-image: ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf
  sysdig-version: 'latest'
  falco-image: falcosecurity/falco
  falco-version: '0.45.2'
```

To pin a container digest, replace the relevant version with `sha256:` followed by the actual 64-character hexadecimal digest. Use a verified digest for production deployments.

Start resolves a mutable Sysdig tag to an immutable image reference and exposes it as the `sysdig-image-ref` output. Stop uses the capture container's image; any explicit Stop image/version override must resolve to the same image ID. Pass the Start output to Analyze to reuse that exact image during extraction. Without this handoff, Analyze resolves its own configured image and warns if the recorded capture metadata differs.

Alternate images must provide compatible `sysdig` or `falco` executables on `PATH`, support the required engine and output formats, and contain compatible Lua chisels if enabled.

### Logging and rule severity

| Input | Accepted values | Controls |
| --- | --- | --- |
| `sysdig-log-level` | `trace`, `debug`, `info`, `warning`, `error`, `critical` | Sysdig diagnostic messages during capture and applicable replay operations |
| `falco-log-level` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug` | Falco engine diagnostics |
| `falco-priority` | Same as Falco log levels | Minimum rule severity included in detection |
| `verbose` | `true`, `false` | Composite action diagnostics |

For normal use, `sysdig-log-level: 'warning'`, `falco-log-level: 'info'` (or `'warning'` for quieter operation), `falco-priority: 'debug'` and `verbose: 'false'` are useful defaults. Raising Falco's minimum priority suppresses lower-priority findings; raising its diagnostic log level does not.

**Replay limitation:** Sysdig can emit diagnostic messages to stdout when `--log-level` is supplied. Explicit logging is therefore omitted from JSON filter replay to avoid corrupting structured output. Chisel replay currently retains the configured log level. See [the replay helper](common/run_sysdig.sh).

## Rules and filters

### Falco security rules

The actions load the standard Falco rules from the selected image and, by default, the bundled [CI/CD rules](rules/falco_cicd_rules.yaml). To load your own rule file, configure Start in live mode or Analyze in analyze mode:

```yaml
with:
  custom-rule-file: '.github/falco/rules/custom_rules.yaml'
  cicd-rules: 'false'
```

Set `cicd-rules: 'false'` when your custom rules replace or duplicate the bundled CI/CD rules. This setting does not disable the upstream standard rules. Check out the repository before the action that loads the custom file, and make sure the rule definitions support the selected Falco engine version.

### Capture filtering

The Start action in analyze mode uses [syscall_ignore.config](start/src/syscall_ignore.config) to exclude noisy event types from the capture. A custom JSON file can be supplied using `config-file`:

```json
{
  "ignore_syscalls": ["switch", "clock_gettime", "getpid"]
}
```

This is an illustrative filter, not the full default list. Filtering reduces capture volume but removes evidence before analysis. Exclude syscalls carefully; events dropped at capture time cannot be recovered during replay.

### Report filtering

Analyze supports extraction filters for outbound connections, written files and processes. See [filters.config](analyze/src/filters.config) for the default exceptions. Use `filters-config` to specify an alternative JSON file:

```json
{
  "outbound_connections": [
    {"description": "Exclude known process", "condition": "proc.name = example-agent"}
  ],
  "written_files": [],
  "processes": []
}
```

These filters customize extracted evidence; Falco detection rules are configured separately. Check out any custom configuration file before the relevant action runs.

## Evidence and reporting

Analyze produces a Markdown security report in the GitHub Actions job summary. On pull-request runs with findings, it also attempts to post a compact rule-count summary as a PR comment. Posting requires appropriate `pull-requests: write` or `issues: write` permissions, subject to repository policy; failed comment delivery is non-fatal. Read-only analysis is sufficient when PR comments are not required.

### Evidence extraction

| Analyze input | Evidence | Default |
| --- | --- | --- |
| `extract-connections` | Outbound connections and contacted IPs | `true` |
| `extract-processes` | Spawned processes | `true` |
| `extract-dns` | DNS domains observed in the capture | `true` |
| `extract-containers` | Container images | `true` |
| `extract-written-files` | Files written during the workload | `false` |
| `extract-chisels` | Lua chisel-based summaries | `false` |
| `extract-hashes` | SHA-256 hashes collected by Stop | `false` |

### Capture artifacts

| Artifact | Contents |
| --- | --- |
| `capture` | `capture.scap` and `capture-metadata.json` (image reference, capture configuration and kernel information) |
| `hashes` | `hashes.txt`, containing executable hashes collected on the original runner |

Executable hashes are collected after capture and represent files still present on the original runner. They are not proof of the exact executable bytes observed at execution time. Do not recalculate these hashes on the analysis runner.

The current implementation uses fixed artifact names, container names and `/tmp` paths. It assumes one capture per workflow and one sensor per runner. Multi-capture isolation is not implemented.

### Optional external integrations

The Analyze action supports the following opt-in integrations:

| Integration | Environment variable | Purpose |
| --- | --- | --- |
| OpenAI | `OPENAI_API_KEY` | Generate a summary of the report |
| VirusTotal | `VT_API_KEY` | Enrich contacted IPs and executable hashes with reputation data |

OpenAI also accepts the inputs `openai-model` (default `gpt-3.5-turbo`) and `openai-user-prompt` (default empty). Select a model supported by your account if using this integration. Supply API keys through secrets in the analysis job, not in the monitored workload.

These services may receive sensitive report contents, IPs or hashes. Enable them only where authorized by your organization's data handling policies.

## Security considerations

- Pin composite actions to reviewed commit SHAs and container images to verified digests in production. A mutable tag such as `latest` can change between runs.
- Use only trusted container sources. Capture and live detection run privileged on the host; do not derive privileged image configuration from untrusted pull-request content.
- Offline Sysdig extraction runs without elevated container privileges, with networking disabled and a read-only capture mount. This is not a general-purpose security sandbox for arbitrary untrusted evidence.
- Treat capture metadata as evidence, not as executable image configuration. The digest handoff supports consistency but is not an independent integrity attestation for a compromised runner.
- Capture artifacts and reports may contain sensitive process arguments, file paths, network activity and other operational information. Restrict artifact access, retention and verbose logs accordingly.
- An isolated analysis job reduces exposure of analysis credentials to the workload, but does not prove the capture is untampered or guarantee detection of every malicious action.
- Keep workflow permissions minimal and use `persist-credentials: false` on checkout when Git credentials are not needed later.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `Initialization issues during scap_init` | Runner kernel, BTF/eBPF support, privileges and Falco/Sysdig version. Avoid legacy Falco 0.39.x for the newer runner kernels. |
| `manifest unknown` | Verify the repository and version together. Use `falcosecurity/falco`, not the legacy `falcosecurity/falco-no-driver`, for modern Falco releases. |
| `Invalid Falco log level or priority` | Check both inputs for missing variables, empty strings or unsupported values. |
| `Sensor exited before capture was stopped` | Review sensor initialization logs; a running container alone does not prove engine readiness. |
| `jq: parse error` during extraction | Check whether Sysdig diagnostic messages or other non-JSON text entered the extraction stream. |
| Custom rule file not found | Check out the repository in the job where the rule is loaded and verify its path. |
| PR comment not posted | Review token permissions and repository policy. Inspect the job summary for the analysis report. |

## Development and testing

The repository includes local composite-action regression workflows under [`.github/workflows`](.github/workflows), covering live mode, capture/replay, configuration, custom rules and reporting. Run the [container configuration workflow](.github/workflows/test-container-configuration.yaml) when changing image sources, versions or logging behavior. The workflow exercises both supported Ubuntu runner labels and passes the resolved capture image reference to Analyze.

For local shell validation:

```bash
bash test/test-resolve-image.sh
bash -n common/resolve_image.sh
bash -n common/run_sysdig.sh
```

See [sysdig-modern-bpf](https://github.com/gccloudone-aurora-collab/sysdig-modern-bpf) for the custom capture image's build and release process. Falco is consumed from the official distribution rather than rebuilt in this repository.

## Upstream and license

This project builds on the work of the [Falco community](https://github.com/falcosecurity/community) and the original [Falco Actions](https://github.com/falcosecurity/falco-actions) project. Falco and Sysdig are independently maintained open source projects.

For upstream vulnerabilities, follow the [Falco security disclosure process](https://github.com/falcosecurity/.github/blob/master/SECURITY.md). For downstream-specific vulnerabilities, use the repository's private vulnerability reporting mechanism where available or contact its maintainers privately.

Licensed under the [Apache License 2.0](LICENSE).
