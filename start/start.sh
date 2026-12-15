#!/usr/bin/env bash
set -euo pipefail
source "$ACTION_PATH/../common/resolve_image.sh"
IGNORE_FILTER_FOLDER="$ACTION_PATH/src"

if [ "$CONFIG_FILE" != "src/syscall_ignore.config" ]; then
  echo "Using custom config file $CONFIG_FILE"
else
  echo "Using default config"
  CONFIG_FILE="$ACTION_PATH/$CONFIG_FILE"
fi

if [ ! -e "$CONFIG_FILE" ]; then
  echo "Config file $CONFIG_FILE does not exist."
  exit 1
fi

if [[ "$VERBOSE" == true ]]; then echo 'Preparing capture filter'; fi
IGNORE_SYSCALLS_FILTER="and not evt.type in ( $(jq -r -f "$IGNORE_FILTER_FOLDER/ignore_syscalls.jq" "$CONFIG_FILE") ) "

validate_capture_log_level "$CAPTURE_LOG_LEVEL"
FULL_IMAGE=$(resolve_capture_image "$REQUESTED_REF" "$CAPTURE_IMAGE" "$CAPTURE_VERSION")
source "$ACTION_PATH/../common/recording.sh"
umask 077
load_recording "$(mktemp -d "$RUNNER_TEMP/gbs.XXXXXXXXXXXX")"
trap cleanup_recording EXIT
printf 'recording=%s\n' "$RECORDING" >>"$GITHUB_STATE"
# Bind only the two private output files.
sudo install -m 600 -o 65532 -g 65532 /dev/null "$RECORDING/capture.scap"
sudo install -m 600 -o 65532 -g 65532 /dev/null "$RECORDING/evidence.jsonl"
# Bound the Docker event history lookup during analysis.
touch "$RECORDING/started"
image_tag=""
if [[ -z "$REQUESTED_REF" ]]; then
  image_tag=$(configured_image_tag "$CAPTURE_VERSION")
fi
docker run -d --init --log-driver none --name "$sensor" --privileged \
  --pid=host --network=host \
  --label "ghost-based-sensors.image-tag=$image_tag" \
  --stop-signal SIGINT \
  -e STRATO_EVIDENCE_FILE=/tmp/evidence.jsonl \
  -e HOST_ROOT=/host \
  -v /proc:/host/proc:ro \
  -v /etc:/host/etc:ro \
  -v /sys:/sys:ro \
  -v "$RECORDING/capture.scap:/tmp/capture.scap" \
  -v "$RECORDING/evidence.jsonl:/tmp/evidence.jsonl" \
  --entrypoint dumpcalls "$FULL_IMAGE" \
  --extcap-interface=modern_bpf \
  --capture \
  --fifo=/tmp/capture.scap \
  --log-level "$CAPTURE_LOG_LEVEL" \
  --extcap-capture-filter "not evt.type in (switch) $IGNORE_SYSCALLS_FILTER"

for _ in {1..30}; do
  [[ "$(docker inspect -f '{{.State.Running}}' "$sensor")" == true ]] || break
  if [[ -s "$RECORDING/capture.scap" ]]; then
    printf 'GBS_RECORDING=%s\n' "$RECORDING" >>"$GITHUB_ENV"
    printf 'capture-image-ref=%s\n' "$FULL_IMAGE" >>"$GITHUB_OUTPUT"
    trap - EXIT
    exit 0
  fi
  sleep 1
done
echo '::error::Capture failed to initialize'
exit 1
