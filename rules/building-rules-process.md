# From a working GitHub Actions workflow to Falco behavior rules

Copy one prompt at a time into ChatGPT. Replace the bracketed inputs and attach the files for that
stage. Each prompt works in a fresh chat. The defaults use the `main` branch of
[Ghost-Based Sensors (GBS)](https://github.com/gccloudone-aurora-collab/ghost-based-sensors),
generate files for you to upload, and report deviations as warnings.

| Stage                 | Give ChatGPT                                      | Get back                                                                          |
| --------------------- | ------------------------------------------------- | --------------------------------------------------------------------------------- |
| 1. Collect a baseline | Working workflow YAML and repository context      | A full workflow that captures and analyzes each selected job                      |
| 2. Generate rules     | Workflow, run URLs and reviewed summary counts    | One native Falco YAML rule file per job or distinct matrix profile                |
| 3. Use the rules      | Working baseline workflow and reviewed rule files | A full operational workflow with each capture replayed against its matching rules |

GBS v2 deletes raw captures after same-job replay. Share only reviewed summaries and expected
behavior. Never attach SCAP, capture archives or raw event logs.

## 1. Enhance a working workflow to collect baselines

```text
I have a working GitHub Actions workflow. Generate the full updated YAML to collect a behavioral baseline for each selected job. I will upload and run it.

Inputs
- Repository and workflow YAML or URL: [paste or attach]
- Jobs to capture: [default: every supported Linux workload job]
- Runner types and matrix variants: [infer from workflow, or specify]
- Ghost-Based Sensors repository: gccloudone-aurora-collab/ghost-based-sensors (ref: main)
- Known branches of behavior to observe: [e.g. no change, update found, PR actually created]

Read the workflow and the Ghost-Based Sensors manifests start/action.yaml, stop/action.yaml, and analyze/action.yaml at the selected ref. Record the resolved commit. Preserve the workload, triggers, job IDs, dependencies, outputs, job conditions, existing action pins, and credential settings. Local replay needs no additional GitHub permissions. Identify any unsupported runner or job for which the workload steps live in a reusable workflow.

For every selected job:
1. Start capture before the first workload step, including checkout. Use gccloudone-aurora-collab/ghost-based-sensors/start@main with id: sensor and mode: analyze.
2. Stop after the last workload step, including an artifact handoff, push, or PR creation. Use gccloudone-aurora-collab/ghost-based-sensors/stop@main with id: stop_sensor, mode: analyze, and if: ${{ always() && steps.sensor.outcome == 'success' }}.
3. Replay with gccloudone-aurora-collab/ghost-based-sensors/analyze@main and if: ${{ always() && steps.stop_sensor.outcome == 'success' }}. Pass capture-image-ref: ${{ steps.sensor.outputs.capture-image-ref }}. Collect processes, connections, DNS, written files, and containers using the declared inputs. Use cicd-rules: false for discovery. Preserve the original workload failure status.
4. Run analysis in each originating job, including each matrix worker. Summarize only sanitized counts across jobs. Never transfer captures.

Return the workflow, job IDs and the normal event that exercises each conditional path. Verify the guards and explain what needs runner testing.

Action source: https://github.com/gccloudone-aurora-collab/ghost-based-sensors
```

## 2. Generate native Falco rules from the evidence

```text
Generate standalone native Falco syscall rules for the jobs in this GitHub Actions workflow. I want alerts when a future job deviates from its intended behavior.

Inputs
- Repository and baseline workflow: [paste or attach]
- Run URLs, job IDs, attempts and matrix variants: [provide what is available]
- For each job: [provide reviewed counts and intended operations]
- Ghost-Based Sensors repository: gccloudone-aurora-collab/ghost-based-sensors (ref: main)
- Intended behavior and permitted variations: [describe, or infer from the workflow]
- Optional known-good rules: [file or commit URL]

Read the workflow at the captured commit and the reviewed summaries. Identify coverage gaps. Counts alone cannot establish which paths, commands or hosts were used. Do not infer exact allowlists from them.

Build .github/falco/<job-id>.yaml for each distinct job. Give matrix variants separate files when their intended behavior differs materially. Write native rules, macros, lists and narrowly scoped exceptions that Ghost-Based Sensors can load with custom-rule-file. Give job-specific rules distinctive names or tags for reporting.

Derive allowed behavior from the job’s purpose and evidence. Distinguish the workload from checkout, runner services and sensor operations. Compare executable paths, ancestry, security-relevant arguments, write targets, remotes and network use. For example, certificate validation can be entirely local after checkout. Permission to push an update branch belongs to the publishing job. Keep stable boundaries specific. Generalize run IDs, temporary names, runner versions and rotating service IPs. An HTTPS port match alone cannot establish the destination hostname. Describe findings in terms the event proves, such as a file opened for writing or a push invoked. Keep secret-bearing command lines out of alert output.

Parse the YAML, check field types and filter literal lengths, and compile each file with the recorded Falco detector version when available. For example, use fd.rnet for a remote CIDR. Our Falco 0.45.2 detector rejected a 304-byte literal with a 256-byte parameter limit. Prefer short conditions that preserve the intended boundary. Run a fresh baseline with the proposed rules in the same job. Investigate baseline alerts. Exercise benign positive and negative controls for the important rules, such as an expected output file versus an unexpected path. Distinguish sample-data checks, engine compilation and actual replay in the validation results.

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

Start with the supplied workflow. Preserve its workload and the capture, stop, failure-handling, local cleanup, and report steps that already work. Verify how the selected analyze action loads a single custom-rule-file. Keep the existing capture-image-ref so extraction uses the matching capture image.

Map each captured job to exactly one loadable rule file. For replay inside the workload job, when filenames match job IDs, use:
  custom-rule-file: '${{ github.workspace }}/.github/falco/${{ github.job }}.yaml'
Keep replay in the same job. Map distinct matrix variants explicitly.

If the reviewed files are already standalone, wire them directly. If shared lists, macros or common rules are supplied separately, generate one self-contained YAML sequence per job. Include required definitions before use, reconcile identical definitions, resolve conflicting names explicitly, and check rule order for overlapping matches. Preserve each job’s permissions profile: a read-only validation job must still alert on publishing behavior allowed in another job.

Keep cicd-rules: false if that was the baseline setting, unless I request the bundled CI/CD detections. Ensure the rules exist on the replay runner. For a PR that can edit its own rules, load the operational policy from a trusted revision, such as the event’s base commit, and evaluate proposed rule changes separately. Treat a missing file, compile error or failed replay as a monitoring error. Report matched job-specific rule names and counts without printing sensitive arguments. A Falco WARNING is a finding. A post-job replay gate can only act after the captured steps have executed.

Return the full workflow YAML, any newly composed rule files, and the exact repository paths. Verify each job-to-capture-to-rule mapping, including failure, skipped jobs and reruns. Compile the final combined rules and replay the corresponding baseline when available. State which checks ran. Generate files only; I will upload and test them.

Ghost-Based Sensors analyze action: https://github.com/gccloudone-aurora-collab/ghost-based-sensors/blob/main/analyze/action.yaml
```
