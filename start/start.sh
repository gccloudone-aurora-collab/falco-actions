#!/usr/bin/env bash
set -euo pipefail
source "$ACTION_PATH/../common/resolve_image.sh"
validate_mode "$MODE"
if [[ "$MODE" == live ]]; then
  if [[ "$VERBOSE" == "true" ]]; then
    set -x
  fi

  validate_detector_level "$DETECTOR_LOG_LEVEL"
  validate_detector_level "$DETECTOR_PRIORITY"
  FULL_IMAGE=$(resolve_image "$DETECTOR_IMAGE" "$DETECTOR_VERSION")
  FULL_IMAGE=$(pin_image "$FULL_IMAGE")
  mounts=()
  if [[ -n "$CUSTOM_RULE_FILE" ]]; then
    [[ -f "$CUSTOM_RULE_FILE" ]] || {
      echo '::error::Custom detection rule file not found'
      exit 1
    }
    mounts+=(-v "$(realpath "$CUSTOM_RULE_FILE"):/etc/falco/rules.d/custom_rules.yaml:ro")
  fi
  if [[ "$DEFAULT_CI_CD_RULES" == "true" ]]; then
    mounts+=(-v "$ACTION_PATH/../rules/cicd_rules.yaml:/etc/falco/rules.d/cicd_rules.yaml:ro")
  fi
  sudo rm -f /tmp/detection_events.json /tmp/report_output.md
  docker run -d \
    --name detector \
    --privileged \
    -v /tmp:/tmp \
    -v /var/run/docker.sock:/host/var/run/docker.sock \
    -v /proc:/host/proc:ro \
    -v /etc:/host/etc:ro \
    "${mounts[@]}" \
    --entrypoint falco "$FULL_IMAGE" \
    -o "log_level=$DETECTOR_LOG_LEVEL" \
    -o "priority=$DETECTOR_PRIORITY" \
    -o "json_output=true" \
    -o "file_output.enabled=true" \
    -o "file_output.keep_alive=false" \
    -o "file_output.filename=/tmp/detection_events.json" \
    -o "engine.kind=modern_ebpf"

  # Wait for the detector container to be fully started
  for _ in {1..30}; do
    if docker ps --filter "name=detector" --filter "status=running" | grep -q detector; then
      break
    fi
    sleep 1
  done

  if ! docker ps --filter "name=detector" --filter "status=running" | grep -q detector; then
    echo "Detector container failed to start"
    exit 1
  fi

  docker logs detector
  exit 0
fi
if [[ "$VERBOSE" == "true" ]]; then
  set -x
fi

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

if [[ "$VERBOSE" == "true" ]]; then
  echo "Config File:"
  cat "$CONFIG_FILE"
fi

echo "Creating ignore filters"
IGNORE_SYSCALLS_FILTER="and not evt.type in ( $(jq -r -f "$IGNORE_FILTER_FOLDER/ignore_syscalls.jq" "$CONFIG_FILE") ) "

if [[ "$VERBOSE" == "true" ]]; then
  echo "Ignored Syscalls:"
  echo "$IGNORE_SYSCALLS_FILTER"
fi

validate_capture_log_level "$CAPTURE_LOG_LEVEL"
FULL_IMAGE=$(resolve_capture_image "$REQUESTED_REF" "$CAPTURE_IMAGE" "$CAPTURE_VERSION")
source "$ACTION_PATH/../common/recording.sh"
umask 077
load_recording "$(mktemp -d "$RUNNER_TEMP/gbs.XXXXXXXXXXXX")"
trap cleanup_recording EXIT
printf 'recording=%s\n' "$RECORDING" >>"$GITHUB_STATE"
# The published dumpcalls image runs as 65532. Expose only its output file.
sudo install -m 600 -o 65532 -g 65532 /dev/null "$RECORDING/capture.scap"
docker run -d --init --log-driver none --name "$sensor" --privileged \
  --pid=host --network=host \
  --stop-signal SIGINT \
  -e HOST_ROOT=/host \
  -v /proc:/host/proc:ro \
  -v /etc:/host/etc:ro \
  -v /sys:/sys:ro \
  -v "$RECORDING/capture.scap:/tmp/capture.scap" \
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
