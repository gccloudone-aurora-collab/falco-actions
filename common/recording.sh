#!/usr/bin/env bash
# Restrict cleanup to a single private directory under the runner temp root.
set -euo pipefail

load_recording() {
  local dir=$1
  if [[ -z "$dir" || ! "${dir##*/}" =~ ^gbs\.[a-zA-Z0-9]{12}$ ||
        "${dir%/*}" != "$RUNNER_TEMP" || -L "$dir" ]]; then
    echo '::error::Expected a local GBS capture from /start in this job' >&2
    return 1
  fi
  export RECORDING="$dir"
  sensor="${dir##*/}"
}

cleanup_recording() {
  [[ -d "$RECORDING" ]] || return 0
  docker rm -f "$sensor" >/dev/null 2>&1 || true
  rm -rf -- "$RECORDING"
}

if [[ "${BASH_SOURCE[0]}" == "$0" && ${1:-} == cleanup ]]; then
  load_recording "${GBS_RECORDING:-}"
  cleanup_recording
fi
