# Ghost-Based Sensors (GBS)

[![License](https://img.shields.io/github/license/gccloudone-aurora-collab/ghost-based-sensors)](./LICENSE)
[![PR Tests](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/actions/workflows/pr-tests.yaml)

Ghost-Based Sensors monitors GitHub Actions runners. Run these actions in the same job.

1. [`/start`](./start) starts [Strato Core](https://github.com/gccloudone-aurora-collab/strato-core)
   to record system calls and collect evidence.
2. Optionally add [`/protect`](./protect) to enforce a Tetragon policy. To cover checkout, use a
   [remote policy](./protect/README.md#protect-checkout) that allows checkout writes.
3. [`/stop`](./stop) closes the recording and verifies the evidence stream.
4. [`/analyze`](./analyze) runs one offline [Falco](https://github.com/falcosecurity/falco) replay,
   writes the job summary and deletes the private files.

Only Falco reads the completed SCAP. Strato Core collects evidence while writing the capture. If you
override the image, use Strato Core `1.0.0-r7` or a compatible image that writes a complete
[schema 1 evidence stream](https://github.com/gccloudone-aurora-collab/strato-core/pull/14). If the
stream is missing or incomplete, `/stop` fails and deletes the recording.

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
coverage limits and how to keep Falco replay. Pass [Falco rules](./rules/README.md) to `/analyze`.

## Sensor image versions

Omit the version inputs to use the images pinned in your GBS release. Each default pairs a readable
tag with a SHA256 digest. GBS pulls by digest, so moving a registry tag cannot change the image used
by that release.

You can override each version with a tag (`v1.8.0`), a digest (`sha256:…`), or both
(`v1.8.0@sha256:…`). Use all 64 lowercase hexadecimal characters of the registry digest. With both
values, the tag is informational. GBS resolves a tag alone at runtime. If you switch repositories,
override the version too unless the mirror serves the same digest.

| Container   | Version input      | Where to set it |
| ----------- | ------------------ | --------------- |
| Falco       | `detector-version` | `analyze`       |
| Strato Core | `capture-version`  | `start`         |
| Tetragon    | `enforcer-version` | `protect`       |

Set capture image overrides on `/start` only. To verify the exact digest during analysis, pass
`capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}` to `/analyze`. The action rejects
a mismatch.

Renovate tracks the Falco and Strato Core tags and digests in [start](./start/action.yaml) and
[analyze](./analyze/action.yaml), the Tetragon pin in [protect](./protect/action.yaml), and the
matching overrides in [PR Tests](./.github/workflows/pr-tests.yaml). Keep each Renovate comment
directly above its version. Strato Core uses `X.Y.Z-rN` so Renovate can pick up packaging revisions
and skip candidate builds.

## Migration

When upgrading from v3, rename the Analyze rule file input to `policy-file`. The previous input is
no longer recognized. Local paths still work without a digest.

SCAP can contain credentials, environment variables and payload bytes. Run all three actions in the
**same job**, including every matrix worker and cleanup job. Pin all three to the same reviewed
commit in production. The example uses the repository checkout for local actions.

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
      - run: git status --short
      - uses: ./stop
        id: stopped
        if: always() && steps.sensor.outcome == 'success'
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
  any v1 stop step too. It uploads before same-job analysis can intervene.
- Remove `mode` from both steps. Falco live mode has been removed. Move `detector-*`, `policy-file`
  and `cicd-rules` from `/start` to `/analyze`. Use `/protect` for enforcement.
- Remove image overrides from `/stop` and capture version, repository and log level from `/analyze`.
  Remove the obsolete `extract-chisels` input.
- Forward only counts to downstream jobs. `capture-count` is 1 on success. `detection-count`
  includes repeated matches. Check the job result before using the count. Missing output means
  analysis is incomplete. For matrices, summarize each worker separately to avoid overwriting
  identically named job outputs.

### Detection rules

Analyze and Protect both accept `policy-file` and `policy-sha256`. Analyze takes Falco rules and
Protect takes a Tetragon policy.

Use a local path or a direct HTTPS URL. For a public rule file, pin the URL to a reviewed commit.
Keep the URL and optional digest under trusted workflow control. Avoid untrusted pull request
inputs.

```yaml
- uses: ./analyze
  if: always() && steps.stopped.outcome == 'success'
  with:
    policy-file: https://raw.githubusercontent.com/ORG/REPO/COMMIT_SHA/.github/gbs/detection/checkout.yaml
    policy-sha256: ${{ vars.DETECTION_RULES_SHA256 }}
```

The commit SHA selects the revision. For an optional file integrity check, set `policy-sha256` to
the 64 hexadecimal characters from `sha256sum checkout.yaml`. This input applies only to URLs.
Analyze downloads once after Stop without credentials or redirects. The server must return HTTP 200
and a nonempty file of at most 1 MiB within 15 seconds. Download or digest failures stop analysis.
The file stays in the private recording directory until cleanup. Falco replay remains offline.

### Job summary

Tables start collapsed. Select a section title to expand its table. Counts and reputation totals
stay visible. Anyone who can view the summary can expand the tables.

Detailed reports are enabled by default. Set `report-details: false` on `/analyze` to show rule
names and counts only. Use that setting when executable paths, usernames, destinations, container
metadata or filenames could reveal sensitive information. Keep rule names safe to publish. GBS omits
raw Falco messages, command lines, environment variables and packet buffers. Each table shows up to
500 rows within a 110 KiB row budget. Counts include rows omitted from the display.

Set `detection-context: 'true'` on `/analyze` to investigate repeated matches. The additional table
groups events by rule, process name, executable, parent name, absolute file path and access mode.
Each group shows its count and first timestamp. GBS tracks the first 500 groups. Rule totals and
`detection-count` include every match. The first process in the rule table describes only the first
event. If the name is missing, GBS uses the executable basename when available.

This table is off by default. It can expose read and write paths independently of inventory filters
and extraction switches. Enable it only when safe to publish. Counts-only mode always hides it. GBS
uses fields emitted by the rule. Missing values appear as a dash. For example, a custom file rule
can include the following output.

```yaml
output: >
  File opened (process=%proc.name exe=%proc.exepath parent=%proc.pname
  file=%fd.name read=%evt.is_open_read write=%evt.is_open_write)
```

| Report                                                     | Input                   | Default |
| ---------------------------------------------------------- | ----------------------- | ------- |
| Matched rules, frequency, priority and first event         | Always included         | On      |
| Outbound TCP/UDP endpoints, outcomes, processes and timing | `extract-connections`   | On      |
| UDP DNS responses, answers, TTLs and requesting processes  | `extract-dns`           | On      |
| Container IDs, names, repositories, tags and digests       | `extract-containers`    | On      |
| Successful executions, parent processes and users          | `extract-processes`     | On      |
| Files opened for writing and the responsible processes     | `extract-written-files` | Off     |
| SHA-256 of executables still available at analysis time    | `extract-hashes`        | Off     |

The extraction switches control reporting and enrichment. Capture-time evidence is collected before
these switches are applied. Network reports group observations by endpoint, process, protocol,
syscall, outcome and captured DNS association. Counts are groups, not unique IPs; each row shows the
number of distinct observations and first/last UTC timestamps. TCP success is a successful connect
syscall, pending is non-blocking initiation, and UDP success is a successful syscall, not proof of
delivery. Private and loopback unicast endpoints are included; external reputation checks still
submit only eligible public IPs. Older capture images lack the new fields and are shown as legacy
observations with unknown outcomes. Port zero and unspecified endpoints are excluded.

DNS reports include the resolver endpoint, question, observed address, TTL and process metadata when
available. Strato Core r9 correlates DNS responses with subsequent connections only for the same
process and an unambiguous, unexpired answer. Missing or ambiguous associations remain blank. DNS
names are not authenticated service identities. Disabling `extract-dns` also hides correlated names
from the network report. No additional SCAP read, DNS lookup, payload or command-line capture is
introduced by reporting.

For detailed container reports, GBS accepts 12- or 64-character hexadecimal IDs from capture and
ignores host cgroups such as `system.slice`. It fills missing fields for up to 256 IDs using the
runner's Docker event history during the capture and targeted container inspections. It requests
only IDs, names, image references and the informational GBS image-tag label. GBS keeps the
configured tag separately while continuing to execute the immutable digest reference. No Docker
socket is mounted in the sensor. Counts-only mode skips these lookups.

Docker retains limited event history. Removed containers, BuildKit workers and other runtimes may
still have missing fields. A digest-only reference has no tag unless GBS preserved its configured
version. A tag-only reference has no digest unless captured or otherwise explicitly known. The
report shows the full registry SHA-256 digest, never a Docker image ID. The tag is informational,
not a verification of the registry tag-to-digest mapping. The table describes observed containers,
not every image built or pushed.

Use [filters-config](./analyze/src/filters.config) for report exclusions. The filters operate on
collected columns. The supported conditions are `field in {"a", "b"}`, `field == "value"` and
`field matches "regex"` (Python regular expressions), joined with `and`. Use trusted configs.
Unsupported display filters fail analysis. Filters leave the original SCAP and Falco rules
unchanged.

Set `reputation-api-key` explicitly to send selected public IPs and optional executable hashes to
VirusTotal. DNS submission also requires `reputation-dns: true`. The detailed report shows verdicts,
scores and engine counts. Disabling report details does not disable configured lookups. GBS does not
upload artifacts, comment on PRs or invoke an AI service.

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
