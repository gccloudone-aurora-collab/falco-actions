const { execFileSync } = require('node:child_process');
const path = require('node:path');

const env = { ...process.env, ACTION_PATH: __dirname };
for (const key of [
  'MODE',
  'DETECTOR_IMAGE',
  'DETECTOR_LOG_LEVEL',
  'DETECTOR_PRIORITY',
  'CAPTURE_IMAGE',
  'CAPTURE_IMAGE_REF',
  'CAPTURE_LOG_LEVEL',
  'DETECTOR_VERSION',
  'CAPTURE_VERSION',
  'CONFIG_FILE',
  'CUSTOM_RULE_FILE',
  'CICD_RULES',
  'VERBOSE',
]) {
  env[key] = process.env['INPUT_' + key.replaceAll('_', '-')] || '';
}
env.REQUESTED_REF = env.CAPTURE_IMAGE_REF;
env.DEFAULT_CI_CD_RULES = env.CICD_RULES;
try {
  execFileSync('bash', [path.join(__dirname, 'start.sh')], { env, stdio: 'inherit' });
} catch {
  process.exitCode = 1;
}
