const { execFileSync } = require('node:child_process');
const path = require('node:path');

if (process.env.INPUT_MODE) {
  console.error('::error::GBS v3 removed mode. Use /start, /stop and /analyze in the same job.');
  process.exit(1);
}

const env = { ...process.env, ACTION_PATH: __dirname };
for (const key of [
  'CAPTURE_IMAGE',
  'CAPTURE_IMAGE_REF',
  'CAPTURE_LOG_LEVEL',
  'CAPTURE_VERSION',
  'CONFIG_FILE',
  'VERBOSE',
]) {
  env[key] = process.env['INPUT_' + key.replaceAll('_', '-')] || '';
}
env.REQUESTED_REF = env.CAPTURE_IMAGE_REF;
try {
  execFileSync('bash', [path.join(__dirname, 'start.sh')], { env, stdio: 'inherit' });
} catch {
  process.exitCode = 1;
}
