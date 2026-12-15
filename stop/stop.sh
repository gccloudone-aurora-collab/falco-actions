#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common/recording.sh"
load_recording "${GBS_RECORDING:-}"
trap cleanup_recording EXIT
umask 077

if [[ "$(docker inspect -f '{{.State.Running}}' "$sensor")" != true ]]; then
  echo '::error::Capture exited before /stop'
  exit 1
fi
image_ref=$(docker inspect -f '{{.Config.Image}}' "$sensor")
docker stop --timeout 30 "$sensor" >/dev/null
if [[ "$(docker inspect -f '{{.State.ExitCode}}' "$sensor")" != 0 ]]; then
  echo '::error::Capture did not shut down gracefully'
  exit 1
fi
docker rm "$sensor" >/dev/null

for file in "$RECORDING/capture.scap" "$RECORDING/evidence.jsonl"; do
  [[ -f "$file" && ! -L "$file" ]]
  sudo chown -h "$(id -u):$(id -g)" "$file"
  chmod 600 "$file"
done
[[ -s "$RECORDING/capture.scap" ]]

# Only the pre-v3 pin lacks the evidence writer. Never retry a partial stream.
if [[ ! -s "$RECORDING/evidence.jsonl" &&
  "$image_ref" == *@sha256:7e6bddc74c7cf0ce8e50b81e1695589f2c4f66b92d5e8fd729f2e4c315367633 ]]; then
  echo '::notice::Strato Core r6 requires one additional local evidence pass.'
  if ! python3 -I "$GITHUB_ACTION_PATH/legacy.py" "$image_ref" 2>/dev/null; then
    echo '::error::Unable to extract evidence with the r6 capture image'
    exit 1
  fi
fi
if ! python3 -I "$GITHUB_ACTION_PATH/../common/evidence.py" verify 2>/dev/null; then
  echo '::error::Incomplete capture evidence. Use a Strato Core image with evidence support.'
  exit 1
fi
printf '%s\n' "$image_ref" >"$RECORDING/ready"
if [[ "$VERBOSE" == true ]]; then echo 'Capture and evidence finalized'; fi
trap - EXIT
