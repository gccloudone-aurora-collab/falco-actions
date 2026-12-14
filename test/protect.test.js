'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scopePolicy } = require('../protect/policy.js');
const agent = require('../protect/agent.js');
const { checkPolicy } = agent;
const { stop } = require('../protect/stop.js');

function policy() {
  const selector = () => ({
    matchArgs: [{ index: 0, operator: 'Equal', values: ['$GITHUB_WORKSPACE/canary', '$OTHER'] }],
    matchActions: [{ action: 'Override', argError: -13 }],
  });
  return {
    apiVersion: 'cilium.io/v1alpha1',
    kind: 'TracingPolicy',
    metadata: { name: 'example' },
    spec: { kprobes: [{ selectors: [selector(), selector()] }, { selectors: [selector()] }] },
  };
}

test('all selectors get the current worker and host PID namespace', () => {
  const scoped = scopePolicy(policy(), 123, '/work/my repo');
  for (const probe of scoped.spec.kprobes) {
    for (const selector of probe.selectors) {
      assert.deepEqual(selector.matchPIDs, [{ operator: 'In', values: [123], followForks: true }]);
      assert.deepEqual(selector.matchNamespaces, [
        { namespace: 'Pid', operator: 'In', values: ['host_ns'] },
      ]);
      assert.deepEqual(selector.matchArgs[0].values, ['/work/my repo/canary', '$OTHER']);
    }
  }
});

test('reject ambiguous scopes, extra hook types and non-enforcing selectors', () => {
  for (const change of [
    (p) => {
      p.spec.kprobes[1].selectors[0].matchPIDs = [];
    },
    (p) => {
      p.spec.kprobes[0].selectors[1].matchNamespaces = [];
    },
    (p) => {
      p.spec.lsmhooks = [{}];
    },
    (p) => {
      p.spec.options = [{ name: 'policy-mode', value: 'monitor' }];
    },
    (p) => {
      p.spec.kprobes[0].selectors[1].matchActions = [{ action: 'Post' }];
    },
    (p) => {
      p.spec.kprobes[1].selectors[0].matchActions[0].argError = 0;
    },
  ]) {
    const input = policy();
    change(input);
    assert.throws(() => scopePolicy(input, 123, '/work'));
  }
});

test('require the expected enabled, enforcing policy and its counters', () => {
  const active = {
    name: 'example',
    domain: 'static',
    state: 'TP_STATE_ENABLED',
    mode: 'TP_MODE_ENFORCE',
    stats: { action_counters: { override: '3' } },
  };
  assert.deepEqual(checkPolicy({ policies: [active] }, 'example'), { overrides: 3n, signals: 0n });
  for (const change of [
    { name: 'other' },
    { domain: 'grpc' },
    { state: 'TP_STATE_PARTIALLY_ENABLED' },
    { mode: 'TP_MODE_MONITOR' },
    { mode: 'TP_MODE_MONITOR_ONLY' },
    { stats: {} },
  ]) {
    assert.throws(() => checkPolicy({ policies: [{ ...active, ...change }] }, 'example'));
  }
});

test('cleanup catches handled denials and always removes only its own agent', (t) => {
  const removed = [];
  t.mock.method(agent, 'removeAgent', (id) => removed.push(id));
  t.mock.method(agent, 'enforcementCounts', () => ({ overrides: 1n, signals: 0n }));
  const env = {
    STATE_container: 'our-agent',
    STATE_policy: 'example',
    STATE_failOnEnforcement: 'true',
    GITHUB_STEP_SUMMARY: '/dev/null',
  };
  assert.throws(() => stop(env), /intervened/);
  stop({ ...env, STATE_failOnEnforcement: 'false' });
  agent.enforcementCounts.mock.mockImplementation(() => {
    throw new Error('offline');
  });
  assert.throws(() => stop({ ...env, STATE_failOnEnforcement: 'false' }), /offline/);
  stop({ STATE_container: 'interrupted' });
  stop({ ...env, STATE_removed: 'true' });
  stop({});
  assert.deepEqual(removed, ['our-agent', 'our-agent', 'our-agent', 'interrupted']);
});
