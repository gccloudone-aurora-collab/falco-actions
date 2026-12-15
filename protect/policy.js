'use strict';

const { createHash } = require('node:crypto');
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
    throw new Error('Expected one named Tetragon TracingPolicy. Use /analyze for Falco rules.');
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

async function downloadPolicy(file, digest) {
  const url = URL.parse(file);
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('Use a direct HTTPS policy URL without credentials or fragments.');
  }
  if (digest && !/^[a-f0-9]{64}$/i.test(digest)) {
    throw new Error('policy-sha256 must contain 64 hexadecimal characters.');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  const chunks = [];
  let size = 0;
  try {
    const response = await fetch(url, {
      redirect: 'error',
      credentials: 'omit',
      signal: controller.signal,
    });
    if (response.status !== 200) throw new Error('Unexpected status');
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > 1024 * 1024) throw new Error('Oversized policy');
      chunks.push(chunk);
    }
  } catch {
    // Transport errors can include private URLs or query strings.
    throw new Error('Policy download failed. Require HTTP 200, 15s maximum and at most 1 MiB.');
  } finally {
    clearTimeout(timer);
    controller.abort();
  }

  const data = Buffer.concat(chunks);
  if (digest && createHash('sha256').update(data).digest('hex') !== digest.toLowerCase()) {
    throw new Error('Downloaded policy does not match policy-sha256.');
  }
  return data;
}

async function loadPolicy(file, digest) {
  const workspace = fs.realpathSync(process.env.GITHUB_WORKSPACE);
  let source = path.join(__dirname, 'policy.yaml');
  let input;
  if (file && /^[a-z][a-z0-9+.-]*:/i.test(file)) {
    input = await downloadPolicy(file, digest);
    source = '-';
  } else if (digest) {
    throw new Error('policy-sha256 requires a remote policy URL.');
  } else if (file) {
    source = fs.realpathSync(path.resolve(workspace, file));
    if (!source.startsWith(workspace + '/') || !fs.statSync(source).isFile()) {
      throw new Error('policy-file must resolve to a regular file under GITHUB_WORKSPACE.');
    }
  }
  const json = execFileSync('yq', ['eval', '-o=json', '.', source], {
    input,
    encoding: 'utf8',
    stdio: 'pipe',
  });
  // JSON.parse also rejects multiple YAML documents emitted by yq.
  return scopePolicy(JSON.parse(json), workerPid(), workspace);
}

module.exports = { downloadPolicy, loadPolicy, scopePolicy };
