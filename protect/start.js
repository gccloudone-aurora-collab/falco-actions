'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { setTimeout: sleep } = require('node:timers/promises');
const { loadPolicy } = require('./policy.js');
const { docker, enforcementCounts, removeAgent, fail } = require('./agent.js');

function resolveImage() {
  // Use the same registry resolution and digest pinning as /start and /analyze.
  return execFileSync(
    'bash',
    [
      '-ec',
      'source "$1"; ref=$(resolve_image "$2" "$3"); pin_image "$ref"; configured_image_tag "$3"',
      'protect',
      path.join(__dirname, '../common/resolve_image.sh'),
      process.env['INPUT_ENFORCER-IMAGE'],
      process.env['INPUT_ENFORCER-VERSION'],
    ],
    { encoding: 'utf8', stdio: 'pipe', timeout: 180000 },
  ).trim();
}

async function waitForPolicy(id, name) {
  const deadline = Date.now() + 60000;
  while (true) {
    try {
      enforcementCounts(id, name);
      return;
    } catch (error) {
      if (docker('inspect', '-f', '{{.State.Running}}', id) !== 'true' || Date.now() >= deadline) {
        throw new Error(
          'Enforcement failed to initialize. ' +
            error.message +
            '\n' +
            docker('logs', '--tail', '12', id),
        );
      }
      await sleep(1000);
    }
  }
}

async function start() {
  const failOnEnforcement = process.env['INPUT_FAIL-ON-ENFORCEMENT'];
  if (!['true', 'false'].includes(failOnEnforcement)) {
    throw new Error('fail-on-enforcement must be true or false.');
  }
  const policy = await loadPolicy(
    process.env['INPUT_POLICY-FILE'],
    process.env['INPUT_POLICY-SHA256'],
  );
  const name = policy.metadata.name;
  const btf = '/sys/kernel/btf/vmlinux';
  fs.accessSync(btf, fs.constants.R_OK);
  const [image, imageTag = ''] = resolveImage().split('\n');
  const dir = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'protect-'));
  const file = path.join(dir, 'policy.yaml');
  let id;
  try {
    // Bind a private snapshot, so subsequent edits to the checkout cannot change the policy.
    fs.writeFileSync(file, JSON.stringify(policy), { mode: 0o600 });
    id = docker(
      'create',
      '--privileged',
      '--pid=host',
      '--cgroupns=host',
      '--network=none',
      '--label',
      'ghost-based-sensors.protect=true',
      '--label',
      'ghost-based-sensors.image-tag=' + imageTag,
      '--mount',
      'type=bind,src=' + btf + ',dst=/var/lib/tetragon/btf,readonly',
      '--mount',
      'type=bind,src=' + file + ',dst=/etc/tetragon/tetragon.tp.d/job.yaml,readonly',
      image,
      '--bpf-dir=protect-' + randomUUID(),
      '--keep-sensors-on-exit=false',
      '--enable-process-ns',
      '--disable-kprobe-multi',
    );

    // Register this specific container for the post action before it can attach any probes.
    fs.appendFileSync(process.env.GITHUB_STATE, 'container=' + id + '\n');
    docker('start', id);
    await waitForPolicy(id, name);
    fs.appendFileSync(
      process.env.GITHUB_STATE,
      'policy=' + name + '\nfailOnEnforcement=' + failOnEnforcement + '\n',
    );
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      'container-id=' + id + '\npolicy-name=' + name + '\nenforcer-image-ref=' + image + '\n',
    );
    console.log('Enforcing ' + name + ' with ' + image);
  } catch (error) {
    if (id) {
      removeAgent(id);
      fs.appendFileSync(process.env.GITHUB_STATE, 'removed=true\n');
    }
    throw error;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

start().catch(fail);
