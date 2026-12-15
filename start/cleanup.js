const { execFileSync } = require('node:child_process');
const path = require('node:path');

if (process.env.STATE_recording) {
  execFileSync('bash', [path.join(__dirname, '../common/recording.sh'), 'cleanup'], {
    env: { ...process.env, GBS_RECORDING: process.env.STATE_recording },
    stdio: 'inherit',
  });
}
