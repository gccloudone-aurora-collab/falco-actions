'use strict';

const fs = require('node:fs');
const agent = require('./agent.js');

function stop(env) {
  const { STATE_container: id, STATE_policy: name } = env;
  if (!id || env.STATE_removed === 'true') return;
  try {
    if (!name) return; // Startup was interrupted before the policy became ready.
    const { overrides, signals } = agent.enforcementCounts(id, name);
    const summary =
      'Policy **' + name + '** recorded ' + overrides + ' overrides and ' + signals + ' signals.';
    console.log(summary);
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, '## Runner protection\n\n' + summary + '\n');
    if (env.STATE_failOnEnforcement === 'true' && (overrides || signals)) {
      throw new Error('The enforcement policy intervened during this job.');
    }
  } finally {
    agent.removeAgent(id);
  }
}

if (require.main === module) {
  try {
    stop(process.env);
  } catch (error) {
    agent.fail(error);
  }
}

module.exports = { stop };
