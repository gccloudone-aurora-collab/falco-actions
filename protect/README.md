# Protect a runner with Tetragon

Add the bundled policy **after checkout and before the workload** on a dedicated Linux runner. Pin the action
to a reviewed commit in production.

```yaml
- name: Protect the build
  uses: gccloudone-aurora-collab/ghost-based-sensors/protect@main
```

The action starts the
[published Tetragon container](https://tetragon.io/docs/installation/container/), then waits up to
60 seconds for the named policy to report both `TP_STATE_ENABLED` and `TP_MODE_ENFORCE`. A failed
load or a monitoring-only policy fails the step. No separate stop step is needed.

In the GitHub Actions post step, the action checks enforcement again, reports override and signal
counts and removes its container. The check fails if the agent or its counters are missing. By
default any intervention fails the job, including a denial that the workload handled. A command that
ignores a denial can still run later steps before the post check. Put publication in a dependent job
if it must wait for the final result.

## Bundled policy

[policy.yaml](./policy.yaml) adapts selected [Falco CI rules](../rules/cicd_rules.yaml) for the
`security_file_open` hook. Each match returns `EACCES` to the caller. The policy applies to the
worker and descendants visible to Tetragon in the host PID namespace. Processes launched by the
Docker daemon, service containers and processes with missing ancestry are outside this scope.

| Selector          | Denied opens                                                                                             | Coverage limits                                                                                                            |
| ----------------- | -------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `workflow-write`  | Write-only and read/write opens of `.yml` and `.yaml` files under `$GITHUB_WORKSPACE/.github/workflows/` | All writers, including a second checkout. Reads and normal build outputs are allowed.                                      |
| `checkout-config` | Opens of `$GITHUB_WORKSPACE/.git/config` except by `/usr/bin/git` and `/usr/lib/git-core/git`            | Includes writes. Alternate Git installations, linked worktrees and temporary credential files need separate consideration. |
| `process-data`    | Opens under `/proc/` with a path ending in `/environ` or `/mem`                                          | Includes self-access. This uses path filters and can match more than Falco's numeric PID pattern.                          |

This controls opens. It does not prevent renames, unlinking, creation of an empty directory entry,
or writes through existing descriptors. Keep Falco for successful event conditions, Git command-line
checks, the broader working tree, and replay. A denied open can be absent from a Falco rule that
requires success. Tetragon reports interventions separately.

## Protect checkout

To start protection before checkout, point `policy-file` at raw YAML from a trusted repository.
Replace `COMMIT_SHA` with a reviewed full commit SHA. Make sure the policy allows checkout to write
workflow files and update Git configuration. The bundled policy can block these operations.

```yaml
- name: Protect with GBS
  uses: gccloudone-aurora-collab/ghost-based-sensors/protect@main
  with:
    policy-file: https://raw.githubusercontent.com/ORG/REPO/COMMIT_SHA/.github/gbs/build-and-scan.yaml
    fail-on-enforcement: 'true'

- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    persist-credentials: false
```

GBS downloads the policy once over HTTPS without sending a GitHub token or following redirects.
The endpoint must return HTTP 200 within 15 seconds and at most 1 MiB. For an additional integrity
check, set `policy-sha256` to the 64 hexadecimal characters from `sha256sum build-and-scan.yaml`.
GBS checks the downloaded bytes before parsing. Any download, digest or validation failure stops
the step. Keep the URL and digest under trusted workflow control, independent of pull request input.

## Supply your own policy

```yaml
- name: Protect this job
  uses: gccloudone-aurora-collab/ghost-based-sensors/protect@main
  with:
    policy-file: .github/tetragon/${{ github.job }}.yaml
```

Start with [a single-file example](../test/config-files/protect.yaml) or copy the bundled policy. A
custom file replaces the bundled one. Use one trusted `cilium.io/v1alpha1` `TracingPolicy` with
`spec.kprobes` and optional `lists` and `options`. Each probe must load unconditionally. Each
selector needs an explicit negative `Override`, `Sigkill` or `Signal` action.
[Signals alone may allow the operation to complete](https://tetragon.io/docs/concepts/enforcement/).
Use an override on a supported hook when denial matters.

The action adds
[PID and namespace filters](https://tetragon.io/docs/concepts/tracing-policy/selectors/) to every
selector. Omit `matchPIDs` and `matchNamespaces` from your source file. Only the literal
`$GITHUB_WORKSPACE/` prefix in `matchArgs[].values` is expanded. The action rejects conflicting
scope, unsupported hook types, monitoring mode and native Falco YAML. It does no Falco expression
translation. Avoid loading the unscoped source directly on a host.

| Input                 | Default                                | Purpose                                                                                                        |
| --------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `policy-file`         | Bundled policy                         | Workspace-relative path, absolute path under the workspace or direct HTTPS URL.                                |
| `policy-sha256`       | Unset                                  | Optional SHA-256 of the remote file. Only valid with an HTTPS URL.                                             |
| `enforcer-image`      | `quay.io/cilium/tetragon`              | Published repository without a tag or digest.                                                                  |
| `enforcer-version`    | [Pinned tag and digest](./action.yaml) | Accepts a tag, `sha256:…` or `tag@sha256:…`. The digest takes precedence.                                      |
| `fail-on-enforcement` | `true`                                 | Set to `false` for intentional denials in tests. Blocking remains active and normal step failures still count. |

The step exposes `enforcer-image-ref`, `policy-name` and `container-id`. See the
[PR workflow](../.github/workflows/pr-tests.yaml) for allowed and denied examples.

## Analyze in the protected job

In a capture job, keep `/start`, then check out the repository, call `/protect` and run the
workload. Keep `/stop` and `if: ${{ always() && steps.sensor.outcome == 'success' }}` when your
start step has `id: sensor`. Protection lasts until its post step. Run `/analyze` immediately after
a successful stop in the same job. Use `always() && steps.stop_sensor.outcome == 'success'` with
`id: stop_sensor` on the stop step so a failed workload still gets analyzed.

## Runner requirements and trust

Use an ephemeral Linux VM with a Node 24 capable Actions runner, Bash, Docker,
[Mike Farah yq v4](https://github.com/mikefarah/yq), readable kernel BTF at
`/sys/kernel/btf/vmlinux`, and eBPF support for the chosen hooks. The bundled policy requires
`fmod_ret`. Run steps directly on the host. The action fails if it cannot find its own
`Runner.Worker` ancestor.

The agent needs privileged Docker access and host PID and cgroup namespaces. It uses a private
network with no external connectivity and read-only mounts for BTF and the rendered policy. Use
reviewed image digests and policies from a trusted revision. Do not select a privileged image or
policy from untrusted pull request content. A process with root or Docker access can interfere with
enforcement. Cleanup depends on the runner reaching its post steps, so discard the VM after an
interrupted run.
