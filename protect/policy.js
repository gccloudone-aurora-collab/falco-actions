'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

// Walk our own ancestors. Another worker on the same machine may run a different job.
function workerPid() {
  let pid = process.ppid;
  while (pid > 1) {
    const status = fs.readFileSync('/proc/' + pid + '/status', 'utf8');
    if (/^Name:\s+Runner\.Worker$/m.test(status)) return pid;
    pid = Number(status.match(/^PPid:\s+(\d+)/m)?.[1]);
  }
  throw new Error('Cannot identify the current Runner.Worker. Run /protect on the Linux host.');
}

function scopePolicy(policy, pid, workspace) {
  if (
    policy?.apiVersion !== 'cilium.io/v1alpha1' ||
    policy.kind !== 'TracingPolicy' ||
    typeof policy.metadata?.name !== 'string' ||
    !/^[a-z0-9][a-z0-9.-]*$/.test(policy.metadata.name)
  ) {
    throw new Error(
      'Expected one named Tetragon TracingPolicy. Use /start or /analyze for Falco rules.',
    );
  }

  // Only accept hook types for which we can scope every selector to this worker.
  const spec = policy.spec;
  if (
    !Array.isArray(spec?.kprobes) ||
    !spec.kprobes.length ||
    Object.keys(spec).some((key) => !['kprobes', 'lists', 'options'].includes(key))
  ) {
    throw new Error('Expected a kprobe policy with optional lists and options.');
  }
  if (spec.options?.some((o) => o.name === 'policy-mode' && o.value !== 'enforce')) {
    throw new Error('The policy must permit enforcement.');
  }

  for (const probe of spec.kprobes) {
    if (probe.ignore || !Array.isArray(probe.selectors) || !probe.selectors.length) {
      throw new Error('Every kprobe needs selectors and must load unconditionally.');
    }
    for (const selector of probe.selectors) {
      if ('matchPIDs' in selector || 'matchNamespaces' in selector) {
        throw new Error(
          '/protect supplies matchPIDs and matchNamespaces. Remove these from the policy.',
        );
      }
      const actions = selector.matchActions;
      if (
        !Array.isArray(actions) ||
        !actions.some(
          (a) =>
            (a.action === 'Override' &&
              Number.isInteger(a.argError) &&
              a.argError < 0 &&
              a.argError >= -4095) ||
            a.action === 'Sigkill' ||
            (a.action === 'Signal' && a.argSig > 0),
        )
      ) {
        throw new Error('Each selector must deny with a negative Override or send a signal.');
      }
      selector.matchPIDs = [{ operator: 'In', followForks: true, values: [pid] }];
      selector.matchNamespaces = [{ namespace: 'Pid', operator: 'In', values: ['host_ns'] }];

      // Substitute only this path prefix, never arbitrary environment variables or shell code.
      for (const arg of selector.matchArgs || []) {
        if (arg.values)
          arg.values = arg.values.map((value) =>
            typeof value === 'string'
              ? value.replace(/^\$GITHUB_WORKSPACE\//, () => workspace + '/')
              : value,
          );
      }
    }
  }
  return policy;
}

function loadPolicy(file) {
  const workspace = fs.realpathSync(process.env.GITHUB_WORKSPACE);
  let source = path.join(__dirname, 'policy.yaml');
  if (file) {
    source = fs.realpathSync(path.resolve(workspace, file));
    if (!source.startsWith(workspace + '/') || !fs.statSync(source).isFile()) {
      throw new Error('policy-file must resolve to a regular file under GITHUB_WORKSPACE.');
    }
  }
  const json = execFileSync('yq', ['eval', '-o=json', '.', source], {
    encoding: 'utf8',
    stdio: 'pipe',
  });
  // JSON.parse also rejects multiple YAML documents emitted by yq.
  return scopePolicy(JSON.parse(json), workerPid(), workspace);
}

module.exports = { loadPolicy, scopePolicy };
