# Ghost-Based Sensors (GBS)

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/ghost-based-sensors)](./LICENSE)
[![PR Tests](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml)

Ghost-Based Sensors monitors GitHub Actions runners. Its reports can show which processes ran, which
files they wrote and where they connected.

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

## Notify on detections

After a successful replay, `/analyze` returns `detection-count` as a decimal string. Each Falco event
counts once, including repeated matches of the same rule. A replay with no matches returns `0`.
Reputation results and extracted evidence do not contribute to this count.

After a job named `capture` uploads the default capture artifact with `/stop`, add these jobs to
forward the count and run a mock notification only when analysis succeeds with detections.

```yaml
jobs:
  # Keep your existing capture job here.
  analyze:
    needs: capture
    runs-on: ubuntu-latest
    permissions:
      actions: read
    outputs:
      detection-count: ${{ steps.analysis.outputs.detection-count }}
    steps:
      - uses: gccloudone-aurora-collab/ghost-based-sensors/analyze@main
        id: analysis

  notify:
    needs: analyze
    if: ${{ fromJSON(needs.analyze.outputs.detection-count) > 0 }}
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - name: Mock DevOps notification
        env:
          COUNT: ${{ needs.analyze.outputs.detection-count }}
        run: echo "GBS detected $COUNT events in run $GITHUB_RUN_ID"
```

## Reputation checks

GBS can check outbound IP addresses, DNS names and executable SHA-256 hashes against the VirusTotal
database. This optional feature requires a
[VirusTotal API key](https://docs.virustotal.com/reference/getting-started). Without a key, GBS
skips lookups and leaves the report columns unchanged.

Store the key as a GitHub Actions secret named `REPUTATION_API_KEY`. To check both IP addresses and
DNS names, configure a trusted `/analyze` step as follows.

```yaml
- uses: gccloudone-aurora-collab/ghost-based-sensors/analyze@main
  with:
    reputation-api-key: ${{ secrets.REPUTATION_API_KEY }}
    reputation-dns: true
```

**Check what you can disclose before enabling lookups.** VirusTotal warns that
[queried indicators can become visible to the community](https://docs.virustotal.com/reference/domain-info).
Use a key [licensed for your workflow](https://docs.virustotal.com/reference/public-vs-premium-api).
Keep secrets away from untrusted pull requests and captures.

- GBS queries public IP addresses when `extract-connections` is enabled (default).
- DNS lookups require both `reputation-dns: true` and `extract-dns: true` (extraction defaults to
  on). GBS skips single-label names and common local suffixes such as `.internal` and `.local`.
  Other names can still identify private systems. A DNS query alone does not establish that a
  connection succeeded.
- With `extract-hashes: true`, GBS also queries executable SHA-256 values. It sends no file
  contents, filenames, process details or SCAP files to VirusTotal.

Existing workflows can keep using the `VT_API_KEY` environment variable. The `reputation-api-key`
input takes precedence and passes the key only to the lookup step.

The report shows the VirusTotal community score separately from the number of engines that flagged
an indicator as malicious or suspicious. The `reputation` column uses the following rules.

| Verdict       | Meaning                                                                   |
| ------------- | ------------------------------------------------------------------------- |
| Suspicious    | At least three engines in either category                                 |
| Review        | One or two flags in either category, with neither count reaching three    |
| No detections | Engines returned results with zero flags. This does not establish safety. |
| Unknown       | No usable analysis or a failed lookup                                     |
| Skipped       | Invalid or excluded indicator, or lookups stopped before this check       |

GBS checks each unique indicator once per analysis. It stops starting new requests after 30 seconds,
a quota or authentication error, or a network failure. Existing results and original evidence remain
available. Reputation alone never blocks a process or fails the job.

## Recording PR tests

The **Live reputation checks** job uses the `GBS` environment's `REPUTATION_API_KEY` secret on a
separate runner. It runs for human-authored PRs from branches in this repository and manual runs on
`main`. Fork and bot PRs still run the offline reputation tests.

The job queries only `1.1.1.1`, `github.com` and the SHA-256 of an empty file. Each result must
include a verdict, a community score and engine counts. The job fails on missing credentials,
unavailable results or exhausted quota. The regular `/analyze` step keeps its advisory behaviour.

[PR Tests](./.github/workflows/pr-tests.yaml) uses GBS v1.0.0 to record the `static` job after
checkout. Review `capture`, `hashes` and the static security report across several trusted runs
before proposing Falco rules. Check rules against fresh captures before enabling any blocking
Tetragon policy with `/protect`. The live and protection tests deliberately trigger detections and
denials. Keep those events out of the baseline.

For multiple recordings in one workflow run, set the same `artifact-prefix` on `/stop` and
`/analyze` for each pair. The local integration test uses `integration-` to produce
`integration-capture` and `integration-hashes`. Omitting the prefix preserves the v1.0.0 names. The
prefix option requires a revision that includes this change.

## Analyze a matrix in one job

Give each worker a unique prefix on `/stop`. List the same prefixes on one `/analyze` step. The
analyzer replays each recording separately and publishes one report with per-artifact counts. The
`capture-count` output counts recordings and `detection-count` sums all events, including repeated
matches. Matrix rows identify their source artifact because concurrent jobs can have overlapping
step timestamps.

```yaml
permissions:
  actions: read
  contents: read

jobs:
  record:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        worker: [one, two, three]
    steps:
      - uses: gccloudone-aurora-collab/ghost-based-sensors/start@main
        id: sensor
        with:
          mode: analyze
      - name: Run workload
        run: |
          /usr/bin/touch /tmp/matrix-evidence
          sleep 2
      - uses: gccloudone-aurora-collab/ghost-based-sensors/stop@main
        if: always() && steps.sensor.outcome == 'success'
        with:
          mode: analyze
          artifact-prefix: worker-${{ matrix.worker }}-

  analyze-matrix:
    needs: record
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: gccloudone-aurora-collab/ghost-based-sensors/analyze@main
        id: analysis
        with:
          artifact-prefixes: |
            worker-one-
            worker-two-
            worker-three-
          extract-hashes: true
```

Use either `artifact-prefix` or `artifact-prefixes`. Each listed prefix must start with a letter or
digit and contain only letters, digits, dots, underscores or hyphens. Duplicate prefixes, missing
captures, missing requested hashes and replay failures fail analysis. All recordings use the same
rules and configured replay image. Set `capture-image-ref` if the workers use a custom image. Pin
all three actions to the same reviewed commit in production.

## Example workflows

See [ghost-based-sensors-demo](https://github.com/gccloudone-aurora-collab/ghost-based-sensors-demo)
for examples of integrating GBS into CI/CD workflows.

## Acknowledgements

Ghost-Based Sensors is an independent fork of
[Falco Actions](https://github.com/falcosecurity/falco-actions) by The Falco Authors. GC Cloud One
adapted the original actions and documentation for GBS and maintains the project under the
[Apache License 2.0](./LICENSE).

## Releases

GBS versions `start`, `stop`, `analyze` and `protect` together. Choose the same
[release](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/releases) for every GBS
step. For example, once v1.0.0 is published, use
`gccloudone-aurora-collab/ghost-based-sensors/start@v1.0.0` and
`gccloudone-aurora-collab/ghost-based-sensors/stop@v1.0.0`.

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
