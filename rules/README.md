# Writing Falco rules for GitHub Actions runners

Use [cicd_rules.yaml](./cicd_rules.yaml) as a starting point for Linux-hosted jobs. Its seven
syscall rules describe observable events. A successful open for writing is evidence that a process
obtained a writable file descriptor. To establish that the contents changed, compare the file or Git
diff. Likewise, executing `git push` establishes an attempt. The Git exit status and remote result
establish its outcome.

For inline blocking, see [runner protection](../protect/README.md). The bundled Tetragon policy
covers selected file operations from these examples. Keep Falco YAML for detection and replay,
including conditions on completed events.

## Load an example in Ghost-Based Sensors

Copy `cicd_rules.yaml` to `.github/falco/github-runner-examples.yaml` in your repository. In a job
that already uses Ghost-Based Sensors (GBS), start capture before checkout, run the workload, stop
capture, then supply the file to the existing analysis step. The analysis runner needs a checkout
that contains the rule file. This snippet assumes the start step has `id: sensor` and the stop step
has `id: stop_sensor`.

```yaml
- name: Replay capture with runner examples
  if: ${{ !cancelled() && steps.stop_sensor.outcome == 'success' }}
  uses: gccloudone-aurora-collab/ghost-based-sensors/analyze@main
  with:
    capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}
    custom-rule-file: ${{ github.workspace }}/.github/falco/github-runner-examples.yaml
    cicd-rules: false
```

Here `cicd-rules: false` disables the bundled GBS rules during tuning. Falco still loads its
configured default rules. A `WARNING` is a finding in the replay report. A compile error fails the
analysis step before replay. Add a workflow decision based on your own named findings if a job
should fail on drift. Replay after publication can flag an unexpected push after it happened.

For distinct jobs, copy and tailor the file as `.github/falco/<job-id>.yaml`, then use
`custom-rule-file: ${{ github.workspace }}/.github/falco/${{ github.job }}.yaml`. Each copy must
include the macros its rules reference. Use a trusted rule revision when evaluating a workload that
can alter the checkout.

## What to keep for each job

| Example                  | Useful signal                                                                                                   | How to tune it                                                                                                                                                    |
| ------------------------ | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Workflow YAML write      | A job opens a file under `.github/workflows/` for writing.                                                      | Keep for most builds. Expected checkout writes use a narrow Git/Node/action-path exception. A workflow generator may need its own writer and path.                |
| Working tree write       | A process obtains write access under the workspace, including to a newly created file.                          | Enable for read-only jobs. Inventory build outputs before enabling on compilers or generators. Git metadata and workflow YAML have separate handling.             |
| Git push                 | Git executes a direct push or a push after supported global options such as `-C path`.                          | Keep for read-only jobs. For release jobs, allow the intended remote and ref shape. Verify that the configured remote actually points to the intended repository. |
| Numeric proc environment | A workflow descendant opens `/proc/<pid>/environ` or its task equivalent for reading.                           | Compare the target in the path with the reader PID/TID. Numeric self-access can match.                                                                            |
| Numeric proc memory      | A workflow descendant opens a numeric process or thread memory file for reading.                                | Inspect the reader and target. The event alone establishes neither a completed dump nor access to another process.                                                |
| Checkout config read     | A process outside the expected readers opens `.git/config` or the checkout credential config under runner temp. | Check your checkout version, credential persistence setting, and actual path. A config file can exist without credentials.                                        |
| Token-prefix search      | A grep-family tool starts with a GitHub token prefix in its arguments.                                          | Expected in a secret-scanning job. The output omits the arguments because they can contain a real token. A pattern read from a file is outside this rule.         |

## Build a profile from captures

1. **Write down the job contract.** A certificate-check job may download one upstream file,
    normalize it, and update two repository paths. Its PR job may stage those paths, create a branch,
    and push. A push is a finding in the first job and can be routine in the second.
2. **Collect representative runs.** Capture the no-change path, the update path, retries, and early
    exits. Record skipped steps. Read the workflow revision that actually ran and compare the step
    timeline with process, file, and network evidence. An unexpected tool in a successful capture
    still needs an explanation.
3. **Choose the process scope.** The example requires a host process descended from `Runner.Worker`.
    This avoids learning unrelated host services as job behavior. Container actions, service
    containers, detached processes and jobs with missing ancestry need separate capture-backed
    scopes. On self-hosted runners, adapt the workspace and credential paths too.
4. **Keep stable boundaries and allow observed variation.** Fix the intended repository, upstream
    name, port, destination path, or Git operation. Allow runner versions, branch run IDs, temp
    suffixes, and artifact-service IPs to change. An executable connecting on port 443 tells you the
    transport and peer address. To establish the service identity, correlate DNS and application
    evidence.
5. **Add the smallest exception supported by the evidence.** Pair a writer with its output path. Add
    the observed parent or Git subcommand when path and executable alone are too broad. Scope each
    exception to the relevant rule and job.
6. **Keep reports useful to a reviewer.** Include the executable, parent, target file, and reader
    PID where relevant. Avoid full command lines, environments, and file buffers in general-purpose
    alerts. Assess capture access and retention separately because raw evidence can contain more data
    than the alert.

For example, if replay shows `/usr/bin/gnucp` writing exactly one refreshed certificate, edit the
existing working-tree rule’s exception:

```yaml
exceptions:
  - name: expected_working_tree_writer
    fields: [proc.exepath, fd.name]
    comps: ["=", "="]
    values:
      - [/usr/bin/gnucp, /home/runner/work/my-repo/my-repo/certs/root.crt]
```

Substitute the path observed in your own capture. With this exception, the same process opening a
workflow file for writing still matches the separate workflow rule.

## Validate the rule and its meaning

Use the same detector image version as your action. With the YAML and a job capture named
`capture.scap` in the current directory, these commands compile the standalone file and replay it in
isolation:

```bash
image=falcosecurity/falco:0.45.2
docker run --rm --entrypoint falco \
  -v "$PWD/github-runner-examples.yaml:/example.yaml:ro" \
  "$image" --validate /example.yaml

docker run --rm --entrypoint falco \
  -v "$PWD/github-runner-examples.yaml:/example.yaml:ro" \
  -v "$PWD/capture.scap:/capture.scap:ro" \
  "$image" -r /example.yaml -o engine.kind=replay \
  -o engine.replay.capture_file=/capture.scap -o json_output=true
```

Then run the action with the same rule file to check the combined rules, job summary, and report
artifact. Confirm at least one expected match and one expected non-match per rule you adopt. A
harmless positive test for the search rule is a workflow step running
`grep -F ghp_ /dev/null || true`. A negative control is the same command searching for
`build_finished`. Neither test requires credentials. For write rules, use a disposable repository
with a dummy workflow file. For procfs rules, use a synthetic capture or an isolated test process
containing only dummy data.

Two compiler errors from our runner work make good regression checks. An IPv4 CIDR such as
`127.0.0.0/8` belongs in an IP network comparison such as `fd.rnet`. Use `fd.rip` for an individual
remote address. Falco 0.45.2 also rejected a 304-byte regular expression for `curl` against a
256-byte filter-parameter limit. Keep each literal short, test its boundaries, and compile with
Falco even when a YAML parser accepts the file.

## Coverage boundaries

Successful file opens cover neither atomic replacement via rename nor deletion or writes through
previously opened descriptors. The Git pattern covers direct CLI invocations and selected common
options. Aliases, other transports and API clients need their own evidence. Git and checkout-reader
exceptions can also hide misuse by those tools. The hosted workspace macro covers the work root
outside named runner infrastructure directories. For custom layouts or multiple checkouts, narrow it
to the actual checkout roots before treating a match as a repository write.

## References

- [Falco rule conditions and operators](https://falco.org/docs/concepts/rules/conditions/)
- [Falco syscall fields and their types](https://falco.org/docs/reference/rules/supported-fields/)
- [GBS analyze action inputs and replay implementation](../analyze/action.yaml)
- [GitHub checkout credential configuration](https://github.com/actions/checkout)
