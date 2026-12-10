# Runner Security Actions

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/falco-actions)](./LICENSE)
[![Test Container Configuration](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-container-configuration.yaml)
[![Test Live Mode](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/falco-actions/actions/workflows/test-live-mode.yaml)

Runtime security monitoring and forensic analysis for GitHub Actions workflows.

These actions observe activity on Linux runners to help identify suspicious behavior, unexpected system changes and potential software supply chain attacks during CI/CD execution.

This repository is a downstream distribution of [falcosecurity/falco-actions](https://github.com/falcosecurity/falco-actions), with configurable container engines, modern eBPF capture, digest-aware image selection and independent diagnostic logging. It uses the official Falco distribution and a [Strato container built from Stratoshark](containers/capture/Dockerfile) for capture and evidence extraction.

[Ghost Based Sensors](https://github.com/gccloudone-aurora-collab/ghost-based-sensors) provides a downstream example of integrating these actions into CI/CD workflows.

## Architecture

| Component | Responsibility | Default container |
| --- | --- | --- |
| Falco | Rule-based live detection and offline analysis | `falcosecurity/falco:0.45.2` |
| Strato | System activity capture and evidence extraction | `ghcr.io/gccloudone-aurora-collab/falco-actions-strato:1.0.0` |
| Runner actions | Sensor lifecycle, capture transfer and reporting | Three composite actions |

The actions support two operating modes:

| Mode | Capture and detection | Best suited for |
| --- | --- | --- |
| Live | Falco monitors the runner directly using modern eBPF | Runtime detection and a job-level security summary |
| Analyze | Strato records a SCAP capture; Falco evaluates the recording in a separate job | Detailed forensic analysis, evidence extraction and customized reports |

These are monitoring and detection tools, not automatic attack prevention or workload isolation mechanisms.

## Requirements

- A Linux runner with Docker, suitable privileges and kernel support for modern eBPF.
- Bash, `jq`, Python 3 and the ability to install the reporting dependencies.
- Access to the selected container registries. Authenticate before starting the actions if using private images.
- `contents: read` for checkout and `actions: read` for best-effort correlation of captured events with workflow steps.

Container CI builds the candidate Strato image and exercises capture, Falco replay and evidence extraction on `ubuntu-latest`. Live Falco tests also cover `ubuntu-24.04`. The initial image targets Linux AMD64. Kernel 7 compatibility requires testing on that kernel; moving to Strato alone does not guarantee it because both tools use Falco’s capture libraries.

## Quick start

The examples pin all three composite actions to the same reviewed commit. Replace `REVIEWED_COMMIT_SHA` with the commit you reviewed from this PR before running these examples. Container repositories, versions and log levels can be overridden independently.

### Live mode

Falco starts before the monitored workload and evaluates events as they occur. Stop terminates the sensor and writes detected events to the GitHub Actions job summary when findings are present.

![Live mode architecture](media/live-mode.png)

```yaml
name: Runner Live Monitoring
on:
  workflow_dispatch:

jobs:
  workload:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    steps:
      - name: Start monitoring
        id: sensor
        uses: gccloudone-aurora-collab/falco-actions/start@REVIEWED_COMMIT_SHA
        with:
          mode: live
          detector-image: falcosecurity/falco
          detector-version: '0.45.2'
          detector-log-level: 'info'
          detector-priority: 'debug'
          verbose: 'false'

      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false

      - name: Run workload
        run: echo 'Run your build or tests here'

      - name: Stop monitoring
        if: ${{ always() && steps.sensor.outcome == 'success' }}
        uses: gccloudone-aurora-collab/falco-actions/stop@REVIEWED_COMMIT_SHA
        with:
          mode: live
```

### Analyze mode

Stratoshark’s `dumpcalls` records system activity on the monitored runner. Stop uploads the capture and executable hashes. A separate job downloads the evidence, replays the capture through Falco, extracts additional information with Strato and produces a security report.

`dumpcalls container → capture.scap → Falco replay + Strato container → security report`

```yaml
name: Runner Capture and Analysis
on:
  workflow_dispatch:

env:
  CAPTURE_IMAGE: ghcr.io/gccloudone-aurora-collab/falco-actions-strato
  CAPTURE_VERSION: '1.0.0'
  CAPTURE_LOG_LEVEL: 'warning'
  DETECTOR_IMAGE: falcosecurity/falco
  DETECTOR_VERSION: '0.45.2'
  DETECTOR_LOG_LEVEL: 'info'
  DETECTOR_PRIORITY: 'debug'
  SENSOR_VERBOSE: 'false'

jobs:
  capture:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    outputs:
      capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}
    steps:
      - name: Start capture
        id: sensor
        uses: gccloudone-aurora-collab/falco-actions/start@REVIEWED_COMMIT_SHA
        with:
          mode: analyze
          capture-image: ${{ env.CAPTURE_IMAGE }}
          capture-version: ${{ env.CAPTURE_VERSION }}
          capture-log-level: ${{ env.CAPTURE_LOG_LEVEL }}
          verbose: ${{ env.SENSOR_VERBOSE }}

      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false

      - name: Run workload
        run: echo 'Run your build or tests here'

      - name: Stop capture
        if: ${{ always() && steps.sensor.outcome == 'success' }}
        uses: gccloudone-aurora-collab/falco-actions/stop@REVIEWED_COMMIT_SHA
        with:
          mode: analyze
          capture-log-level: ${{ env.CAPTURE_LOG_LEVEL }}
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
        uses: gccloudone-aurora-collab/falco-actions/analyze@REVIEWED_COMMIT_SHA
        with:
          capture-image-ref: ${{ needs.capture.outputs.capture-image-ref }}
          capture-log-level: ${{ env.CAPTURE_LOG_LEVEL }}
          detector-image: ${{ env.DETECTOR_IMAGE }}
          detector-version: ${{ env.DETECTOR_VERSION }}
          detector-log-level: ${{ env.DETECTOR_LOG_LEVEL }}
          detector-priority: ${{ env.DETECTOR_PRIORITY }}
          extract-written-files: 'true'
          extract-hashes: 'true'
          verbose: ${{ env.SENSOR_VERBOSE }}
```

The Stop action runs even if the workload fails, provided Start succeeded. The analysis job in this example runs only after the capture job succeeds. To analyze failed workloads, implement an explicit downstream condition and verify that capture artifacts are available.

## Configuration reference

The interface names components by role: `capture-*` configures recording and evidence extraction; `detector-*` configures rule evaluation. The current backends remain Strato and Falco respectively.

All inputs are optional. Supply boolean-style values as strings (`'true'` or `'false'`). An explicitly empty value does not necessarily fall back to the action default.

| Input | Start | Stop | Analyze | Default / behavior |
| --- | :---: | :---: | :---: | --- |
| `mode` | Yes | Yes | — | `live`; use `analyze` for Strato capture |
| `capture-image` | Yes | Yes | Yes | `ghcr.io/gccloudone-aurora-collab/falco-actions-strato`; Stop inherits capture unless overridden |
| `capture-version` | Yes | Yes | Yes | `1.0.0`; Stop inherits capture unless overridden |
| `capture-image-ref` | Input / Output | — | Yes | Empty; digest reference overrides image/version. Local image IDs are supported for same-runner tests. |
| `capture-log-level` | Yes | Yes | Yes | `warning`; Wireshark diagnostic levels |
| `detector-image` | Yes | — | Yes | `falcosecurity/falco` |
| `detector-version` | Yes | — | Yes | `0.45.2` |
| `detector-log-level` | Yes | — | Yes | `info` |
| `detector-priority` | Yes | — | Yes | `debug` |
| `cicd-rules` | Yes | — | Yes | `true`; bundled CI/CD rules |
| `custom-rule-file` | Yes | — | Yes | Empty; custom Falco rule file |
| `config-file` | Yes | — | — | `src/syscall_ignore.config`; capture filtering |
| `filters-config` | — | — | Yes | `src/filters.config`; report extraction filters |
| `verbose` | Yes | Yes | Yes | `false`; action diagnostics |

Start uses Detector inputs only in live mode and capture inputs only in analyze mode. Falco rule files are evaluated in live mode or during offline analysis, not during Strato capture. See the [Start](start/action.yaml), [Stop](stop/action.yaml) and [Analyze](analyze/action.yaml) definitions for authoritative defaults.

### Container images and versioning

Image inputs accept a repository **without** a tag or digest. Version inputs accept a tag or a complete `sha256:` digest.

```yaml
with:
  capture-image: ghcr.io/gccloudone-aurora-collab/falco-actions-strato
  capture-version: '1.0.0'
  detector-image: falcosecurity/falco
  detector-version: '0.45.2'
```

To pin a container digest, replace the relevant version with `sha256:` followed by the actual 64-character hexadecimal digest. Use a verified digest for production deployments.

Start resolves a mutable Strato tag to an immutable image reference and exposes it as the `capture-image-ref` output. Stop uses the capture container's image; any explicit Stop image/version override must resolve to the same image ID. Pass the Start output to Analyze to reuse that exact image during extraction. Without this handoff, Analyze uses the image recorded in capture metadata, falling back to its configured image/version for older captures. Local image IDs work only on the Docker host where the image was built; use registry digests across jobs.

Strato images must provide `dumpcalls` and `strato` on `PATH`, modern eBPF support, and the Falco events dissector. Falco images must provide a compatible `falco` executable. Capture and replay use the same Strato image. Offline extraction runs without network access or host privileges.

### Logging and rule severity

| Input | Accepted values | Controls |
| --- | --- | --- |
| `capture-log-level` | `noisy`, `debug`, `info`, `message`, `warning`, `critical`, `error` | Strato diagnostic messages during capture and applicable replay operations |
| `detector-log-level` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug` | Falco engine diagnostics |
| `detector-priority` | Same as Falco log levels | Minimum rule severity included in detection |
| `verbose` | `true`, `false` | Composite action diagnostics |

For normal use, `capture-log-level: 'warning'`, `detector-log-level: 'info'` (or `'warning'` for quieter operation), `detector-priority: 'debug'` and `verbose: 'false'` are useful defaults. Raising Falco's minimum priority suppresses lower-priority findings; raising its diagnostic log level does not.

Strato diagnostics are sent to stderr, keeping JSON evidence output separate. See [the replay helper](common/extract_evidence.sh).

## Rules and filters

### Detection rules

The actions load the standard Falco rules from the selected image and, by default, the bundled [CI/CD rules](rules/cicd_rules.yaml). To load your own rule file, configure Start in live mode or Analyze in analyze mode:

```yaml
with:
  custom-rule-file: '.github/security/rules/custom_rules.yaml'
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
    {"description": "Exclude known process", "condition": "proc.name == \"example-agent\""}
  ],
  "written_files": [],
  "processes": []
}
```

Report conditions now use **Strato/Wireshark display-filter syntax**, for example `proc.name in {"curl", "wget"}`. Existing Sysdig report filters must be converted; capture filters and Falco rules retain Falco syntax. These filters customize extracted evidence; Falco detection rules are configured separately. Check out any custom configuration file before the relevant action runs.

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
| `extract-chisels` | Removed; setting `true` fails with a migration error | `false` |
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
- Offline Strato extraction runs without elevated container privileges, with networking disabled and a read-only capture mount. This is not a general-purpose security sandbox for arbitrary untrusted evidence.
- Treat capture metadata as evidence, not as executable image configuration. The digest handoff supports consistency but is not an independent integrity attestation for a compromised runner.
- Capture artifacts and reports may contain sensitive process arguments, file paths, network activity and other operational information. Restrict artifact access, retention and verbose logs accordingly.
- An isolated analysis job reduces exposure of analysis credentials to the workload, but does not prove the capture is untampered or guarantee detection of every malicious action.
- Keep workflow permissions minimal and use `persist-credentials: false` on checkout when Git credentials are not needed later.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `Initialization issues during scap_init` | Runner kernel, BTF/eBPF support, privileges and Falco/Strato version. Avoid legacy Falco 0.39.x for the newer runner kernels. |
| `manifest unknown` | Verify the repository and version together. Use `falcosecurity/falco`, not the legacy `falcosecurity/falco-no-driver`, for modern Falco releases. |
| `Invalid detector log level or priority` | Check both inputs for missing variables, empty strings or unsupported values. |
| `Sensor exited before capture was stopped` | Review sensor initialization logs; a running container alone does not prove engine readiness. |
| `jq: parse error` during extraction | Check whether Strato diagnostic messages or other non-JSON text entered the extraction stream. |
| Custom rule file not found | Check out the repository in the job where the rule is loaded and verify its path. |
| PR comment not posted | Review token permissions and repository policy. Inspect the job summary for the analysis report. |

## Development and testing

The repository includes local composite-action regression workflows under [`.github/workflows`](.github/workflows), covering live mode, capture/replay, configuration, custom rules and reporting. Run the [container configuration workflow](.github/workflows/test-container-configuration.yaml) when changing image sources, versions or logging behavior. The workflow builds the capture container, verifies capture and replay on `ubuntu-latest`, and exercises live detection on both supported Ubuntu runner labels.

For local shell validation:

```bash
bash test/test-resolve-image.sh
bash -n common/resolve_image.sh
bash -n common/extract_evidence.sh
```

The [Strato Dockerfile](containers/capture/Dockerfile) builds Stratoshark 1.0.0 CLI tools with Falco libraries 0.26.1, matching the default Falco 0.45.2 library version. It contains no Sysdig executable. The build pins the Stratoshark commit and verifies the Falco libraries archive checksum.

After merging, run **Publish Capture Container** from `main` to create `ghcr.io/gccloudone-aurora-collab/falco-actions-strato:1.0.0`. Ensure the package is publicly readable before using it on unauthenticated runners. PR validation builds and uses a local image, so it does not require a prepublished package. Falco is consumed from the official distribution.

```bash
docker build -t falco-actions-strato -f containers/capture/Dockerfile .
docker run --rm falco-actions-strato --version
```

This migration replaces `sysdig-image`, `sysdig-version`, `sysdig-image-ref` and `sysdig-log-level` with their `capture-*` equivalents. The former `strato-*` inputs also become `capture-*`, and `falco-*` inputs become `detector-*`. Remove `extract-chisels: true`; Sysdig Lua chisels and the old top-connections chisel summary are unsupported. DNS extraction remains best-effort from captured buffers, and container metadata may be absent: this image does not load a container metadata enrichment plugin. Executable hashes continue to be collected on the capture runner.

## Upstream and license

This project builds on the work of the [Falco community](https://github.com/falcosecurity/community) and the original [Falco Actions](https://github.com/falcosecurity/falco-actions) project. Falco and Strato are independently maintained open source projects.

For upstream vulnerabilities, follow the [Falco security disclosure process](https://github.com/falcosecurity/.github/blob/master/SECURITY.md). For downstream-specific vulnerabilities, use the repository's private vulnerability reporting mechanism where available or contact its maintainers privately.

Licensed under the [Apache License 2.0](LICENSE).
