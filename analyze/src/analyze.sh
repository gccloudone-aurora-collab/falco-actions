#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../common/recording.sh"
load_recording "${GBS_RECORDING:-}"
trap cleanup_recording EXIT
umask 077
if [[ ! -s "$RECORDING/ready" || ! -s "$RECORDING/capture.scap" ||
  -L "$RECORDING/ready" || -L "$RECORDING/capture.scap" ]]; then
  echo '::error::Run /stop before /analyze in this job'
  exit 1
fi
if [[ -n "${REQUESTED_REF:-}" && "$REQUESTED_REF" != "$(<"$RECORDING/ready")" ]]; then
  echo '::error::Capture image reference does not match /start'
  exit 1
fi
if [[ -n "${POLICY_FILE:-}" && -n "${CUSTOM_RULE_FILE:-}" ]]; then
  echo '::error::Specify only one of policy-file and custom-rule-file'
  exit 1
fi
export CUSTOM_RULE_FILE="${POLICY_FILE:-${CUSTOM_RULE_FILE:-}}"

# Resolve remote rules inside the cleanup trap, before offline replay.
if [[ ${CUSTOM_RULE_FILE:-} =~ ^[a-zA-Z][a-zA-Z0-9+.-]*: ]]; then
  if ! timeout 15s python3 -I "$ACTION_PATH/src/download_rules.py" 2>/dev/null; then
    echo '::error::Check the direct HTTPS rule URL, HTTP 200 response, 15s timeout, 1 MiB limit and optional SHA-256.'
    exit 1
  fi
  export CUSTOM_RULE_FILE="$RECORDING/custom_rules.yaml"
elif [[ -n "${POLICY_SHA256:-}" ]]; then
  echo '::error::policy-sha256 requires an HTTPS policy-file'
  exit 1
fi
if [[ "$FILTERS_CONFIG" == src/filters.config ]]; then
  FILTERS_CONFIG="$ACTION_PATH/$FILTERS_CONFIG"
fi
if ! python3 -I "$ACTION_PATH/../common/evidence.py" prepare "$FILTERS_CONFIG" 2>/dev/null; then
  echo '::error::Invalid local evidence or report filters'
  exit 1
fi
rm -f -- "$RECORDING/evidence.jsonl"
# Detector stdout, diagnostics and parsing errors may contain raw event data.
if [[ "$VERBOSE" == true ]]; then echo 'Replaying Falco rules on the stopped capture'; fi
if ! bash "$ACTION_PATH/src/replay.sh" >/dev/null 2>&1; then
  echo '::error::Local replay failed. Check the detector image and rules.'
  exit 1
fi
rm -f -- "$RECORDING/capture.scap"
if [[ "$EXTRACT_HASHES" == true ]]; then
  python3 -I "$ACTION_PATH/src/report.py" hashes 2>/dev/null || {
    echo '::error::Executable hashing failed'
    exit 1
  }
fi
if [[ -n "$REPUTATION_API_KEY" ]]; then
  args=()
  if [[ "$EXTRACT_CONNECTIONS" == true ]]; then args+=(--ips "$RECORDING/outbound.txt"); fi
  if [[ "$EXTRACT_DNS" == true && "$REPUTATION_DNS" == true ]]; then
    args+=(--domains "$RECORDING/dns_extract_json.txt")
  fi
  if [[ "$EXTRACT_HASHES" == true ]]; then args+=(--hashes "$RECORDING/hashes.txt"); fi
  mkdir "$RECORDING/reputation"
  if ! python3 -I "$ACTION_PATH/src/integrations/reputation.py" \
    --output-dir "$RECORDING/reputation" "${args[@]}" >/dev/null 2>&1; then
    rm -rf -- "$RECORDING/reputation"
    echo '::warning::Reputation checks failed'
  fi
fi
python3 -I "$ACTION_PATH/src/report.py" summary 2>/dev/null || {
  echo '::error::Unable to summarize local evidence'
  exit 1
}
