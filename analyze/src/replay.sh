#!/usr/bin/env bash
# Replay one stopped recording without forwarding detector output to the job log.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../common/resolve_image.sh"

validate_detector_level "$DETECTOR_LOG_LEVEL"
validate_detector_level "$DETECTOR_PRIORITY"
mounts=()
if [[ -n "$CUSTOM_RULE_FILE" ]]; then
  [[ -f "$CUSTOM_RULE_FILE" ]] || {
    echo '::error::Custom detection rule file not found'
    exit 1
  }
  mounts+=(-v "$(realpath "$CUSTOM_RULE_FILE"):/etc/falco/rules.d/custom_rules.yaml:ro")
fi
if [[ "$DEFAULT_CI_CD_RULES" == true ]]; then
  mounts+=(-v "$ACTION_PATH/../rules/cicd_rules.yaml:/etc/falco/rules.d/cicd_rules.yaml:ro")
fi
FULL_IMAGE=$(resolve_image "$DETECTOR_IMAGE" "$DETECTOR_VERSION")
FULL_IMAGE=$(pin_image "$FULL_IMAGE")

touch "$RECORDING/detection_events.json"
docker run --rm --network none --log-driver none \
  --label "ghost-based-sensors.image-tag=$(configured_image_tag "$DETECTOR_VERSION")" \
  -v "$RECORDING/capture.scap:/tmp/capture.scap:ro" \
  -v "$RECORDING/detection_events.json:/tmp/detection_events.json" \
  "${mounts[@]}" \
  --entrypoint falco "$FULL_IMAGE" \
  -o "log_level=$DETECTOR_LOG_LEVEL" -o "priority=$DETECTOR_PRIORITY" \
  -o "stdout_output.enabled=false" -o "json_output=true" -o "file_output.enabled=true" -o "file_output.keep_alive=false" \
  -o "file_output.filename=/tmp/detection_events.json" -o "engine.kind=replay" \
  -o "engine.replay.capture_file=/tmp/capture.scap"
