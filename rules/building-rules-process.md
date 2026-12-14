# From a working GitHub Actions workflow to Falco behavior rules

Copy one prompt at a time into ChatGPT. Replace the bracketed inputs and attach the files for that
stage. Each prompt works in a fresh chat. The defaults use the `main` branch of
[Ghost-Based Sensors (GBS)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors),
generate files for you to upload, and report deviations as warnings.

| Stage                 | Give ChatGPT                                      | Get back                                                                          |
| --------------------- | ------------------------------------------------- | --------------------------------------------------------------------------------- |
| 1. Collect a baseline | Working workflow YAML and repository context      | A full workflow that captures and analyzes each selected job                      |
| 2. Generate rules     | That workflow, run URLs, report and evidence ZIPs | One native Falco YAML rule file per job or distinct matrix profile                |
| 3. Use the rules      | Working baseline workflow and reviewed rule files | A full operational workflow with each capture replayed against its matching rules |

For example, the first attempt of the GoC validation job produced `security-report-validate-1.zip`
and `evidence-validate-1.zip`. The report ZIP held `report_output.md`. The evidence ZIP held
`capture.scap`, `capture-metadata.json` and `hashes.txt`. Attach both ZIPs and the run URL to
prompt 2.

## 1. Enhance a working workflow to collect baselines

```text
I have a working GitHub Actions workflow. Generate the full updated YAML to collect a behavioral baseline for each selected job. I will upload and run it.

Inputs
- Repository and workflow YAML or URL: [paste or attach]
- Jobs to capture: [default: every supported Linux workload job]
- Runner types and matrix variants: [infer from workflow, or specify]
- Ghost-Based Sensors repository: gccloudone-aurora-collab/ghost-based-sensors (ref: main)
- Known branches of behavior to observe: [e.g. no change, update found, PR actually created]

Read the workflow and the Ghost-Based Sensors manifests start/action.yaml, stop/action.yaml, and analyze/action.yaml at the selected ref. Record the resolved commit. Preserve the workload, triggers, job IDs, dependencies, outputs, job conditions, existing action pins, and credential settings. Add only the permissions the integration needs, such as actions: read for replay’s job lookup. Identify any unsupported runner or job for which the workload steps live in a reusable workflow.

For every selected job:
1. Start capture before the first workload step, including checkout. Use gccloudone-aurora-collab/ghost-based-sensors/start@main with id: sensor and mode: analyze.
2. Stop after the last workload step, including an artifact handoff, push, or PR creation. Use gccloudone-aurora-collab/ghost-based-sensors/stop@main with id: stop_sensor, mode: analyze, and if: ${{ always() && steps.sensor.outcome == 'success' }}.
3. Replay with gccloudone-aurora-collab/ghost-based-sensors/analyze@main and if: ${{ !cancelled() && steps.stop_sensor.outcome == 'success' }}. Pass capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}. Collect processes, connections, DNS, written files, and containers using the declared inputs. Use cicd-rules: false for discovery. The stop action uploads executable hashes. Setting extract-hashes: false avoids downloading them again during replay. Preserve the original workload failure status.
4. Preserve each job’s report and evidence separately. Ghost-Based Sensors uses fixed staging artifact names capture and hashes. For sequential jobs, replay first, then archive those two artifacts under a job-and-attempt-specific name and release the staging names before the next capture uploads. Match only those exact artifacts. Verify parallel jobs, matrix report names, and rerun behavior explicitly. If parallel jobs collide, describe a workable isolation plan and its scheduling impact. A job-specific final archive name alone cannot prevent a staging collision. Use only the inputs declared by the published actions.

Return the complete workflow and a short handoff table with job ID, report name, evidence name, and the normal event that exercises each conditional path. Cite the action manifests that establish the inputs and artifact names. Check YAML, shell syntax, conditions and artifact handoffs. Identify what still needs a runner test. Generate files only.

Action source: https://github.com/gccloudone-aurora-collab/ghost-based-sensors
```

## 2. Generate native Falco rules from the evidence

```text
Generate standalone native Falco syscall rules for the jobs in this GitHub Actions workflow. I want alerts when a future job deviates from its intended behavior.

Inputs
- Repository and baseline workflow: [paste or attach]
- Run URLs, job IDs, attempts and matrix variants: [provide what is available]
- For each job: [attach the security-report ZIP and matching evidence ZIP]
- Ghost-Based Sensors repository: gccloudone-aurora-collab/ghost-based-sensors (ref: main)
- Intended behavior and permitted variations: [describe, or infer from the workflow]
- Optional known-good rules: [file or commit URL]

Read the workflow at the captured commit, the run logs, report, capture metadata and raw capture where accessible. Match each artifact to its job and attempt. Determine the detector version from the logs and the capture image from metadata. State which job paths actually ran. For inaccessible evidence, identify the gap. A successful run can contain unrelated or undesirable activity.

Build .github/falco/<job-id>.yaml for each distinct job. Give matrix variants separate files when their intended behavior differs materially. Write native rules, macros, lists and narrowly scoped exceptions that Ghost-Based Sensors can load with custom-rule-file. Give job-specific rules distinctive names or tags for reporting.

Derive allowed behavior from the job’s purpose and evidence. Distinguish the workload from checkout, runner services and sensor operations. Compare executable paths, ancestry, security-relevant arguments, write targets, remotes and network use. For example, certificate validation can be entirely local after checkout. Permission to push an update branch belongs to the publishing job. Keep stable boundaries specific. Generalize run IDs, temporary names, runner versions and rotating service IPs. An HTTPS port match alone cannot establish the destination hostname. Describe findings in terms the event proves, such as a file opened for writing or a push invoked. Keep secret-bearing command lines out of alert output.

Parse the YAML, check field types and filter literal lengths, and compile each file with the recorded Falco detector version when available. For example, use fd.rnet for a remote CIDR. Our Falco 0.45.2 detector rejected a 304-byte literal with a 256-byte parameter limit. Prefer short conditions that preserve the intended boundary. Replay each available capture with its matching rules when possible. Investigate baseline alerts. Exercise benign positive and negative controls for the important rules, such as an expected output file versus an unexpected path. Distinguish sample-data checks, engine compilation and actual replay in the validation results.

Deliver the downloadable rule files, a small job-to-file mapping, coverage gaps, and the verified custom-rule-file input. Cite the workflow/run and authoritative Falco sources used. Generate files only.

Rule structure: https://falco.org/docs/concepts/rules/basic-elements/
Filter fields: https://falco.org/docs/reference/rules/supported-fields/
Condition syntax: https://falco.org/docs/concepts/rules/conditions/
Upstream rule example: https://github.com/falcosecurity/falco-actions/blob/main/rules/falco_cicd_rules.yaml
```

## 3. Convert the baseline workflow to operational validation

```text
Convert this working baseline workflow into its normal operational version. Continue capturing each job and use Falco replay to evaluate it against its reviewed rules.

Inputs
- Working baseline workflow: [paste or attach]
- Reviewed rule files and intended job IDs or matrix variants: [attach and identify]
- Optional shared rule fragments: [attach if applicable]
- Ghost-Based Sensors repository: gccloudone-aurora-collab/ghost-based-sensors (ref: main)
- Findings policy: [default: report warnings; fail on selected findings only if I explicitly request a gate]

Start with the supplied workflow. Preserve its workload and the capture, stop, failure-handling, artifact isolation, and report steps that already work. Verify how the selected analyze action loads a single custom-rule-file. Keep the existing capture-image-ref so extraction uses the matching capture image.

Map each captured job to exactly one loadable rule file. For replay inside the workload job, when filenames match job IDs, use:
  custom-rule-file: '${{ github.workspace }}/.github/falco/${{ github.job }}.yaml'
If analysis runs in a different job, github.job identifies the analyzer. Map the originating job and its capture explicitly. Do the same for distinct matrix variants.

If the reviewed files are already standalone, wire them directly. If shared lists, macros or common rules are supplied separately, generate one self-contained YAML sequence per job. Include required definitions before use, reconcile identical definitions, resolve conflicting names explicitly, and check rule order for overlapping matches. Preserve each job’s permissions profile: a read-only validation job must still alert on publishing behavior allowed in another job.

Keep cicd-rules: false if that was the baseline setting, unless I request the bundled CI/CD detections. Ensure the rules exist on the replay runner. For a PR that can edit its own rules, load the operational policy from a trusted revision, such as the event’s base commit, and evaluate proposed rule changes separately. Treat a missing file, compile error or failed replay as a monitoring error. Report matched job-specific rule names and counts without printing sensitive arguments. A Falco WARNING is a finding. A post-job replay gate can only act after the captured steps have executed.

Return the full workflow YAML, any newly composed rule files, and the exact repository paths. Verify each job-to-capture-to-rule mapping, including failure, skipped jobs and reruns. Compile the final combined rules and replay the corresponding baseline when available. State which checks ran. Generate files only; I will upload and test them.

Ghost-Based Sensors analyze action: https://github.com/gccloudone-aurora-collab/ghost-based-sensors/blob/main/analyze/action.yaml
Upstream usage example: https://github.com/falcosecurity/falco-actions/blob/be9d39c065df4766a869d697a31ba6fccdb2fbc9/.github/workflows/test-analyze-mode-config.yaml#L51
```

## Sources and worked examples

- **GBS inputs and artifact names.** These manifests show the capture image output, fixed artifact
  names, replay inputs, and report naming at the revision checked for this guide. Recheck the
  selected ref when reusing the prompts.
  [Start](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/blob/a5ddfa5bc1bf0b5d04c9b3679c23acbb14737b95/start/action.yaml)
  ·
  [Stop](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/blob/a5ddfa5bc1bf0b5d04c9b3679c23acbb14737b95/stop/action.yaml)
  ·
  [Analyze](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/blob/a5ddfa5bc1bf0b5d04c9b3679c23acbb14737b95/analyze/action.yaml)
- **Workflow and artifact handling.** Use these references for status guards, permissions, archive
  pattern matching and deletion after a successful merge.
  [GitHub Actions expressions](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions)
  ·
  [Workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
  ·
  [Artifact merge inputs](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/merge/action.yml)
- **Rule authoring.** Use the field types to select valid comparisons and the exception
  documentation to express an allowed process and target together.
  [Falco fields](https://falco.org/docs/reference/rules/supported-fields/) ·
  [Conditions](https://falco.org/docs/concepts/rules/conditions/) ·
  [Exceptions](https://falco.org/docs/concepts/rules/exceptions/)
- **Worked GoC example.** Use these as references for capture placement and rule structure. Derive
  each new job’s exceptions from its own evidence.
  [PR validation baseline workflow](https://github.com/gccloudone-aurora-collab/goc-root-cert-mirror/blob/0647ef07618b8109f5166eeef793bb0e3cc53dba/.github/workflows/pr-validate-goc-root-ca.yml)
  ·
  [Validation run](https://github.com/gccloudone-aurora-collab/goc-root-cert-mirror/actions/runs/48709857210)
  ·
  [Update-check rules](https://github.com/gccloudone-aurora-collab/goc-root-cert-mirror/blob/0647ef07618b8109f5166eeef793bb0e3cc53dba/.github/falco/check-and-download.yaml)
