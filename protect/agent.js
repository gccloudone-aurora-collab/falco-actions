'use strict';

const { spawnSync } = require('node:child_process');

function docker(...args) {
  const result = spawnSync('docker', args, {
    encoding: 'utf8',
    stdio: 'pipe',
    timeout: args[0] === 'exec' ? 5000 : 30000,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error('docker ' + args[0] + ' failed. ' + result.stderr);
  // The agent emits startup diagnostics on stderr. Keep other commands' stdout machine-readable.
  return (args[0] === 'logs' ? result.stdout + result.stderr : result.stdout).trim();
}

function checkPolicy(status, name) {
  const policy = status.policies?.find((p) => p.domain === 'static' && p.name === name);
  if (
    !policy ||
    policy.error ||
    policy.state !== 'TP_STATE_ENABLED' ||
    policy.mode !== 'TP_MODE_ENFORCE'
  ) {
    throw new Error(
      'Policy ' +
        name +
        ' is not enforcing (' +
        (policy?.state || 'absent') +
        ', ' +
        (policy?.mode || 'unknown') +
        ').',
    );
  }
  // The v1.8 API uses protobuf JSON. Zero-valued counters are omitted.
  const counters = policy.stats?.action_counters;
  if (!counters) throw new Error('Missing enforcement counters for ' + name);
  return { overrides: BigInt(counters.override ?? 0), signals: BigInt(counters.signal ?? 0) };
}

function enforcementCounts(id, name) {
  const result = docker('exec', id, 'tetra', 'tracingpolicy', 'list', '-o', 'json');
  return checkPolicy(JSON.parse(result), name);
}

function removeAgent(id) {
  try {
    // Allow the daemon to detach its programs before removing the container.
    docker('stop', '--timeout', '20', id);
  } finally {
    docker('rm', '--force', id);
  }
}

function fail(error) {
  // Docker diagnostics can include multiple lines and input from the policy file.
  const message = error.message
    .slice(-2500)
    .replaceAll('%', '%25')
    .replaceAll('\r', '%0D')
    .replaceAll('\n', '%0A');
  console.error('::error::' + message);
  process.exitCode = 1;
}

module.exports = { docker, checkPolicy, enforcementCounts, removeAgent, fail };
