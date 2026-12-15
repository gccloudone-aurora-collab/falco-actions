# Ghost-Based Sensors (GBS)

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/ghost-based-sensors)](./LICENSE)
[![PR Tests](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml)

Ghost-Based Sensors monitors GitHub Actions runners. In analyze mode, its job summary shows matched
rules and counts of processes, files, containers and network activity.

Use [`/start`](./start) and [`/stop`](./stop) around your workflow steps. In `live` mode,
[Falco](https://github.com/falcosecurity/falco) evaluates rules as the job runs. In `analyze` mode,
[Strato Core](https://github.com/gccloudone-aurora-collab/strato-core) captures system calls with
eBPF for [`/analyze`](./analyze) to replay against [Falco rules](./rules/README.md).

Add [`/protect`](./protect) after checkout to enforce a Tetragon policy while the job runs. It works
on its own or alongside `live` monitoring or `analyze` capture.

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

The [bundled policy](./protect/policy.yaml) denies selected file opens in the runner worker's
process tree. It covers workflow YAML writes, access to checkout Git configuration outside Git, and
process environment and memory files. The action checks enforcement before returning and cleans up
automatically at the end of the job. By default, an intervention fails the job even when the command
handles the error.

See the [protection guide](./protect/README.md) for custom Tetragon policies, runner requirements,
coverage limits and how to keep Falco replay. Existing Falco rule files stay with `/start` and
`/analyze`.

## Sensor image versions

Omit the version inputs to use the images pinned in your GBS release. Each default pairs a readable
tag with a SHA256 digest. GBS pulls by digest, so moving a registry tag cannot change the image used
by that release.

You can override each version with a tag (`v1.8.0`), a digest (`sha256:…`), or both
(`v1.8.0@sha256:…`). Use all 64 lowercase hexadecimal characters of the registry digest. With both
values, the tag is informational. GBS resolves a tag alone at runtime. If you switch repositories,
override the version too unless the mirror serves the same digest.

| Container   | Version input      | Where to set it                              |
| ----------- | ------------------ | -------------------------------------------- |
| Falco       | `detector-version` | `start` in live mode or `analyze` for replay |
| Strato Core | `capture-version`  | `start` in analyze mode                      |
| Tetragon    | `enforcer-version` | `protect`                                    |

For example, set a Falco tag on the live step or supply a digest from a repository variable on the
protection step.

```yaml
- uses: gccloudone-aurora-collab/ghost-based-sensors/start@v1.0.0
  with:
    mode: live
    detector-version: '0.45.2'

- uses: gccloudone-aurora-collab/ghost-based-sensors/protect@v1.0.0
  with:
    enforcer-version: ${{ vars.TETRAGON_DIGEST }}
```

For capture, leave the image inputs on `stop` unset. If the `start` step has `id: sensor`, pass
`capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}` to `analyze` in the same job.
This immutable reference takes precedence over `capture-image` and `capture-version`.

Renovate tracks the Falco and Strato Core tags and digests in [start](./start/action.yaml) and
[analyze](./analyze/action.yaml), the Tetragon pin in [protect](./protect/action.yaml), and the
matching overrides in [PR Tests](./.github/workflows/pr-tests.yaml). Keep each Renovate comment
directly above its version. Strato Core uses `X.Y.Z-rN` so Renovate can pick up packaging revisions
and skip candidate builds.

## Migrate to v2

SCAP can contain credentials, environment variables and payload bytes. In v2, run all three actions
in the **same job**, including every matrix worker and cleanup job. Pin all three to the same
reviewed v2 commit in production. The example uses the repository checkout for local actions.

```yaml
permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    outputs:
      detections: ${{ steps.analysis.outputs.detection-count }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: ./start
        id: sensor
        with:
          mode: analyze
      - run: git status --short
      - uses: ./stop
        id: stopped
        if: always() && steps.sensor.outcome == 'success'
        with:
          mode: analyze
      - uses: ./analyze
        id: analysis
        if: always() && steps.stopped.outcome == 'success'
        with:
          extract-written-files: true
```

For other repositories, replace the local action paths with
`gccloudone-aurora-collab/ghost-based-sensors/start@<commit>`, `/stop` and `/analyze` at that
commit. Use trusted actions and rule files. See the [matrix test](.github/workflows/pr-tests.yaml).

- Remove `artifact-prefix`, `artifact-prefixes`, capture downloads and separate replay jobs. Replace
  any v1 stop step too. It uploads before v2 analysis can intervene.
- Forward only counts to downstream jobs. `capture-count` is 1 on success. `detection-count`
  includes repeated matches. Check the job result before using the count. Missing output means
  analysis is incomplete. For matrices, summarize each worker separately to avoid overwriting
  identically named job outputs.
- The summary lists up to 100 rule names and aggregate counts. Keep rule names public-safe. No
  evidence ZIPs, full reports, PR comments or automatic OpenAI calls are produced. The
  `openai-model` and `openai-user-prompt` inputs have been removed.
- Set `reputation-api-key` explicitly to send selected public IPs and optional executable hashes to
  VirusTotal. DNS submission also requires `reputation-dns: true`. Only aggregate verdicts appear in
  the summary. Ambient `VT_API_KEY` no longer enables requests.

### Capture lifetime

Use a disposable Linux runner with Docker, sudo, Bash, jq, Python 3.10+ and Node 24 action support.
Start creates a private directory under `RUNNER_TEMP`. Stop closes the capture. Analyze replays it
once, removes the capture before reputation queries and deletes temporary evidence on exit,
including on error. A post-job hook retries cleanup if analysis was skipped.

Other code running as the runner user or with Docker privileges can access local data. Never cache
or upload runner temporary directories. A hard shutdown can prevent cleanup, so discard the VM or
wipe its storage before reuse. Upgrading leaves earlier v1 artifacts untouched. Review access,
remove sensitive artifacts and rotate credentials that may have been exposed.

## Acknowledgements

Ghost-Based Sensors is an independent fork of
[Falco Actions](https://github.com/falcosecurity/falco-actions) by The Falco Authors. GC Cloud One
adapted the original actions and documentation for GBS and maintains the project under the
[Apache License 2.0](./LICENSE).

## Releases

GBS versions `start`, `stop`, `analyze` and `protect` together. Choose the same
[release](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/releases) for every GBS
step.

Use [Conventional Commits](https://www.conventionalcommits.org/) for commits on `main`. When squash
merging, keep the prefix in the final commit title.

| Example commit                                  | Version change after v1.0.0 |
| ----------------------------------------------- | --------------------------- |
| `fix(analyze): report outbound IP addresses`    | Patch                       |
| `feat(protect): support custom policies`        | Minor                       |
| `feat(start)!: remove the legacy capture input` | Major                       |

A `BREAKING CHANGE:` footer also signals a major change. Routine `docs:` and `chore:` commits alone
do not start a release.

On pushes to `main`, [Release Please](./.github/workflows/release-please.yaml) opens or updates a
release PR with the proposed changelog, `version.txt` and release manifest. The first release starts
at v1.0.0 and includes changes after the GBS rebrand. Review the notes and merge the release PR to
publish the GitHub Release and its exact version tag. To retry, run **Release Please** manually on
`main`.

The workflow uses the built-in `GITHUB_TOKEN`. Under **Settings → Actions → General → Workflow
permissions**, enable **Allow GitHub Actions to create and approve pull requests**. The workflow
does not approve or merge its own PRs.
